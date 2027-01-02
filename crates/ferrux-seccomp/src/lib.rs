//! Deterministic, safe `seccomp-bpf` filter engine for Ferrux.
//!
//! Designed for `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap execution with strict
//! workspace lint compliance: no panics, no unchecked indexing, and no unchecked arithmetic.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Byte length of the Linux `struct seccomp_data` ABI layout.
pub const SECCOMP_DATA_LEN: usize = 64;

/// Maximum number of classic-BPF instructions allowed in a single [`SeccompFilter`].
pub const MAX_FILTER_INSNS: usize = 128;

/// Maximum number of stacked filters allowed in a [`SeccompStack`].
pub const MAX_STACK_FILTERS: usize = 16;

/// Maximum cumulative classic-BPF instructions allowed across a [`SeccompStack`].
pub const MAX_TOTAL_STACK_INSNS: usize = 1024;

/// Number of 32-bit scratch memory slots in classic BPF (`BPF_MEMWORDS`).
pub const BPF_MEMWORDS: usize = 16;

// Linux x86_64 strict-mode syscall numbers.
pub const SYS_READ_X86_64: i32 = 0;
pub const SYS_WRITE_X86_64: i32 = 1;
pub const SYS_RT_SIGRETURN_X86_64: i32 = 15;
pub const SYS_EXIT_X86_64: i32 = 60;

// Linux classic `SECCOMP_RET_*` return value masks and action tags.
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
pub const SECCOMP_RET_DATA_MASK: u32 = 0x0000_ffff;
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// Classic BPF instruction classes (bits 2..0).
pub const BPF_CLASS_MASK: u16 = 0x07;
pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

// Classic BPF operand size (bits 4..3).
pub const BPF_SIZE_MASK: u16 = 0x18;
pub const BPF_W: u16 = 0x00;
pub const BPF_H: u16 = 0x08;
pub const BPF_B: u16 = 0x10;

// Classic BPF addressing mode (bits 7..5).
pub const BPF_MODE_MASK: u16 = 0xe0;
pub const BPF_IMM: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_MEM: u16 = 0x60;

// Classic BPF source operand (bit 3).
pub const BPF_SRC_MASK: u16 = 0x08;
pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;

// Classic BPF ALU / JMP operation codes (bits 7..4).
pub const BPF_OP_MASK: u16 = 0xf0;
pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_NEG: u16 = 0x80;
pub const BPF_MOD: u16 = 0x90;
pub const BPF_XOR: u16 = 0xa0;

// Classic BPF JMP opcodes.
pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;

// Classic BPF RET source (bits 4..3).
pub const BPF_RVAL_MASK: u16 = 0x18;
pub const BPF_A: u16 = 0x10;

// Classic BPF MISC ops.
pub const BPF_MISCOP_MASK: u16 = 0xf8;
pub const BPF_TAX: u16 = 0x00;
pub const BPF_TXA: u16 = 0x80;

// Byte offsets into `struct seccomp_data`.
pub const OFFSET_NR: u32 = 0;
pub const OFFSET_ARCH: u32 = 4;
pub const OFFSET_IP_LO: u32 = 8;
pub const OFFSET_IP_HI: u32 = 12;
pub const OFFSET_ARGS: u32 = 16;

/// Errors produced during seccomp filter validation, stacking, or evaluation.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SeccompError {
    /// Filter program contains zero instructions.
    EmptyFilter,
    /// Filter program exceeds [`MAX_FILTER_INSNS`].
    TooManyInstructions,
    /// Filter stack has reached [`MAX_STACK_FILTERS`].
    FilterStackFull,
    /// Mode transition is disallowed (e.g., pushing a BPF filter in strict mode).
    InvalidModeTransition,
    /// Instruction opcode is not in the supported classic-BPF subset.
    UnsupportedInstruction { index: usize, code: u16 },
    /// Jump attempts to branch backward (or uses a negative signed offset).
    BackwardJump { index: usize },
    /// Jump target falls outside the filter program.
    JumpOutOfBounds { index: usize },
    /// Filter does not end with a `BPF_RET` instruction.
    MissingReturn,
    /// Read offset into `SeccompData` is out of bounds.
    InvalidDataOffset { index: usize, offset: u32 },
    /// Scratch memory slot index exceeds [`BPF_MEMWORDS`].
    InvalidScratchSlot { index: usize, slot: u32 },
    /// Division or modulo by zero.
    DivisionByZero { index: usize },
    /// Evaluation exceeded the instruction execution cap.
    StepLimitExceeded,
    /// Cumulative instructions across the filter stack exceed [`MAX_TOTAL_STACK_INSNS`].
    TotalInstructionLimitExceeded,
    /// Installing a BPF filter requires `PR_SET_NO_NEW_PRIVS` or `CAP_SYS_ADMIN`.
    NoNewPrivsRequired,
    /// Filter stack internal state is inconsistent (fail-closed).
    InvalidStackState,
}

/// Linux `struct seccomp_data` passed to seccomp-bpf filters.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SeccompData {
    /// System call number.
    pub nr: i32,
    /// Audit architecture identifier (e.g., `AUDIT_ARCH_X86_64`).
    pub arch: u32,
    /// User-space instruction pointer at syscall entry.
    pub instruction_pointer: u64,
    /// Up to six raw syscall arguments.
    pub args: [u64; 6],
}

impl SeccompData {
    /// Construct a new [`SeccompData`] with zeroed `instruction_pointer` and `args`.
    #[must_use]
    pub const fn new(nr: i32, arch: u32) -> Self {
        Self {
            nr,
            arch,
            instruction_pointer: 0,
            args: [0; 6],
        }
    }

    /// Serialize to the 64-byte little-endian Linux `struct seccomp_data` layout.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SECCOMP_DATA_LEN] {
        let mut buf = [0u8; SECCOMP_DATA_LEN];
        write_bytes(&mut buf, 0, &self.nr.to_le_bytes());
        write_bytes(&mut buf, 4, &self.arch.to_le_bytes());
        write_bytes(&mut buf, 8, &self.instruction_pointer.to_le_bytes());
        let mut i = 0usize;
        while i < 6 {
            if let Some(arg) = self.args.get(i)
                && let Some(start) = i.checked_mul(8).and_then(|o| o.checked_add(16))
            {
                write_bytes(&mut buf, start, &arg.to_le_bytes());
            }
            i = i.saturating_add(1);
        }
        buf
    }

    /// Bounds-checked 32-bit little-endian read from `struct seccomp_data`.
    pub fn read_u32(&self, offset: u32) -> Result<u32, SeccompError> {
        let bytes = self.to_bytes();
        let start = offset as usize;
        let end = start
            .checked_add(4)
            .ok_or(SeccompError::InvalidDataOffset { index: 0, offset })?;
        let slice = bytes
            .get(start..end)
            .ok_or(SeccompError::InvalidDataOffset { index: 0, offset })?;
        let (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) =
            (slice.first(), slice.get(1), slice.get(2), slice.get(3))
        else {
            return Err(SeccompError::InvalidDataOffset { index: 0, offset });
        };
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    /// Bounds-checked 16-bit little-endian read from `struct seccomp_data`.
    pub fn read_u16(&self, offset: u32) -> Result<u16, SeccompError> {
        let bytes = self.to_bytes();
        let start = offset as usize;
        let end = start
            .checked_add(2)
            .ok_or(SeccompError::InvalidDataOffset { index: 0, offset })?;
        let slice = bytes
            .get(start..end)
            .ok_or(SeccompError::InvalidDataOffset { index: 0, offset })?;
        let (Some(&b0), Some(&b1)) = (slice.first(), slice.get(1)) else {
            return Err(SeccompError::InvalidDataOffset { index: 0, offset });
        };
        Ok(u16::from_le_bytes([b0, b1]))
    }

    /// Bounds-checked 8-bit read from `struct seccomp_data`.
    pub fn read_u8(&self, offset: u32) -> Result<u8, SeccompError> {
        let bytes = self.to_bytes();
        let start = offset as usize;
        bytes
            .get(start)
            .copied()
            .ok_or(SeccompError::InvalidDataOffset { index: 0, offset })
    }
}

fn write_bytes(dst: &mut [u8], start: usize, src: &[u8]) {
    let mut i = 0usize;
    while i < src.len() {
        if let (Some(target), Some(&val)) = (
            start.checked_add(i).and_then(|idx| dst.get_mut(idx)),
            src.get(i),
        ) {
            *target = val;
        }
        i = i.saturating_add(1);
    }
}

/// Seccomp evaluation action ordered from least restrictive (`Allow`) to most (`KillProcess`).
///
/// Precedence:
/// `KillProcess` > `KillThread` > `Trap` > `Errno(u16)` > `Trace(u16)` > `Log` > `Allow`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SeccompAction {
    /// Terminate the entire process group.
    KillProcess,
    /// Terminate the calling thread.
    KillThread,
    /// Deliver `SIGSYS` to the calling thread.
    Trap,
    /// Fail the syscall with the given errno value.
    Errno(u16),
    /// Notify a tracing process with the given 16-bit data value.
    Trace(u16),
    /// Allow the syscall and emit an audit log entry.
    Log,
    /// Allow the syscall without logging.
    Allow,
}

impl SeccompAction {
    /// Numeric restrictiveness rank (higher is more restrictive).
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Log => 1,
            Self::Trace(_) => 2,
            Self::Errno(_) => 3,
            Self::Trap => 4,
            Self::KillThread => 5,
            Self::KillProcess => 6,
        }
    }

    /// Return the more restrictive of `self` and `other`.
    ///
    /// On equal severity class, `self` is preserved (deterministic tie-break).
    #[must_use]
    pub const fn most_restrictive(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    /// Decode a raw Linux `SECCOMP_RET_*` return word into a [`SeccompAction`].
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        let data = (raw & SECCOMP_RET_DATA_MASK) as u16;
        match raw & SECCOMP_RET_ACTION_FULL {
            SECCOMP_RET_KILL_PROCESS => Self::KillProcess,
            SECCOMP_RET_KILL_THREAD => Self::KillThread,
            SECCOMP_RET_TRAP => Self::Trap,
            SECCOMP_RET_ERRNO => Self::Errno(data),
            SECCOMP_RET_TRACE => Self::Trace(data),
            SECCOMP_RET_LOG => Self::Log,
            SECCOMP_RET_ALLOW => Self::Allow,
            _ => Self::KillProcess,
        }
    }

    /// Encode this action as a Linux `SECCOMP_RET_*` return word.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Self::KillThread => SECCOMP_RET_KILL_THREAD,
            Self::Trap => SECCOMP_RET_TRAP,
            Self::Errno(e) => SECCOMP_RET_ERRNO | (e as u32),
            Self::Trace(d) => SECCOMP_RET_TRACE | (d as u32),
            Self::Log => SECCOMP_RET_LOG,
            Self::Allow => SECCOMP_RET_ALLOW,
        }
    }
}

/// Operating mode of a thread's seccomp policy.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SeccompMode {
    /// No seccomp restrictions active.
    Disabled,
    /// Only `read`, `write`, `exit`, and `sigreturn` are permitted.
    Strict,
    /// Stacked classic-BPF filter programs are evaluated on each syscall.
    Filter,
}

/// Syscall numbers permitted in strict mode for a target architecture.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct StrictSyscalls {
    pub read: i32,
    pub write: i32,
    pub exit: i32,
    pub sigreturn: i32,
}

impl StrictSyscalls {
    /// Default Linux `x86_64` strict-mode syscall numbers.
    pub const X86_64: Self = Self {
        read: SYS_READ_X86_64,
        write: SYS_WRITE_X86_64,
        exit: SYS_EXIT_X86_64,
        sigreturn: SYS_RT_SIGRETURN_X86_64,
    };

    /// Evaluate a syscall number under strict mode.
    #[must_use]
    pub const fn evaluate(&self, nr: i32) -> SeccompAction {
        if nr == self.read || nr == self.write || nr == self.exit || nr == self.sigreturn {
            SeccompAction::Allow
        } else {
            SeccompAction::KillThread
        }
    }
}

/// A single classic-BPF instruction (`struct sock_filter`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl BpfInsn {
    /// Empty no-op placeholder instruction (`RET Allow`).
    pub const NOP_RET_ALLOW: Self = Self {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };

    /// `LD.W [k]` — load 32-bit word from `SeccompData` at offset `k`.
    #[must_use]
    pub const fn ld_abs_w(k: u32) -> Self {
        Self {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `LD.H [k]` — load 16-bit half-word from `SeccompData` at offset `k`.
    #[must_use]
    pub const fn ld_abs_h(k: u32) -> Self {
        Self {
            code: BPF_LD | BPF_H | BPF_ABS,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `LD.B [k]` — load 8-bit byte from `SeccompData` at offset `k`.
    #[must_use]
    pub const fn ld_abs_b(k: u32) -> Self {
        Self {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `LD #k` — load immediate 32-bit constant into accumulator `A`.
    #[must_use]
    pub const fn ld_imm(k: u32) -> Self {
        Self {
            code: BPF_LD | BPF_W | BPF_IMM,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `LDX #k` — load immediate 32-bit constant into index register `X`.
    #[must_use]
    pub const fn ldx_imm(k: u32) -> Self {
        Self {
            code: BPF_LDX | BPF_W | BPF_IMM,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `ALU op #k` — apply ALU operation with immediate constant `k`.
    #[must_use]
    pub const fn alu_k(op: u16, k: u32) -> Self {
        Self {
            code: BPF_ALU | op | BPF_K,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `ALU op X` — apply ALU operation with index register `X`.
    #[must_use]
    pub const fn alu_x(op: u16) -> Self {
        Self {
            code: BPF_ALU | op | BPF_X,
            jt: 0,
            jf: 0,
            k: 0,
        }
    }

    /// `JA k` — unconditional forward jump by `k` instructions relative to `pc + 1`.
    #[must_use]
    pub const fn jmp_ja(k: u32) -> Self {
        Self {
            code: BPF_JMP | BPF_JA,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// Conditional jump comparing `A` against immediate `k`.
    #[must_use]
    pub const fn jmp_k(op: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self {
            code: BPF_JMP | op | BPF_K,
            jt,
            jf,
            k,
        }
    }

    /// Conditional jump comparing `A` against register `X`.
    #[must_use]
    pub const fn jmp_x(op: u16, jt: u8, jf: u8) -> Self {
        Self {
            code: BPF_JMP | op | BPF_X,
            jt,
            jf,
            k: 0,
        }
    }

    /// `RET #k` — return immediate `SECCOMP_RET_*` constant.
    #[must_use]
    pub const fn ret_k(k: u32) -> Self {
        Self {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `RET A` — return accumulator `A`.
    #[must_use]
    pub const fn ret_a() -> Self {
        Self {
            code: BPF_RET | BPF_A,
            jt: 0,
            jf: 0,
            k: 0,
        }
    }

    /// `TAX` — copy accumulator `A` to index register `X`.
    #[must_use]
    pub const fn tax() -> Self {
        Self {
            code: BPF_MISC | BPF_TAX,
            jt: 0,
            jf: 0,
            k: 0,
        }
    }

    /// `TXA` — copy index register `X` to accumulator `A`.
    #[must_use]
    pub const fn txa() -> Self {
        Self {
            code: BPF_MISC | BPF_TXA,
            jt: 0,
            jf: 0,
            k: 0,
        }
    }
}

/// Statically validated, bounded classic-BPF seccomp filter.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SeccompFilter {
    insns: [BpfInsn; MAX_FILTER_INSNS],
    len: usize,
}

impl SeccompFilter {
    /// Validate and store a classic-BPF instruction slice into a bounded filter.
    pub fn from_slice(program: &[BpfInsn]) -> Result<Self, SeccompError> {
        validate_program(program)?;
        let mut insns = [BpfInsn::NOP_RET_ALLOW; MAX_FILTER_INSNS];
        let mut i = 0usize;
        while i < program.len() {
            if let (Some(dst), Some(&src)) = (insns.get_mut(i), program.get(i)) {
                *dst = src;
            }
            i = i.saturating_add(1);
        }
        Ok(Self {
            insns,
            len: program.len(),
        })
    }

    /// Number of instructions in this validated filter.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the filter has no instructions.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Execute the filter against `data` with bounded step count.
    pub fn evaluate(&self, data: &SeccompData) -> Result<SeccompAction, SeccompError> {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; BPF_MEMWORDS];
        let mut pc: usize = 0;
        let mut steps: usize = 0;

        while pc < self.len {
            if steps >= MAX_FILTER_INSNS {
                return Err(SeccompError::StepLimitExceeded);
            }
            steps = steps.saturating_add(1);

            let Some(&insn) = self.insns.get(pc) else {
                return Err(SeccompError::JumpOutOfBounds { index: pc });
            };

            if (insn.code & 0xff00) != 0 {
                return Err(SeccompError::UnsupportedInstruction {
                    index: pc,
                    code: insn.code,
                });
            }

            let class = insn.code & BPF_CLASS_MASK;
            match class {
                BPF_LD => {
                    let mode = insn.code & BPF_MODE_MASK;
                    let size = insn.code & BPF_SIZE_MASK;
                    a = match (mode, size) {
                        (BPF_IMM, BPF_W) => insn.k,
                        (BPF_ABS, BPF_W) => {
                            data.read_u32(insn.k)
                                .map_err(|_| SeccompError::InvalidDataOffset {
                                    index: pc,
                                    offset: insn.k,
                                })?
                        }
                        (BPF_ABS, BPF_H) => u32::from(data.read_u16(insn.k).map_err(|_| {
                            SeccompError::InvalidDataOffset {
                                index: pc,
                                offset: insn.k,
                            }
                        })?),
                        (BPF_ABS, BPF_B) => u32::from(data.read_u8(insn.k).map_err(|_| {
                            SeccompError::InvalidDataOffset {
                                index: pc,
                                offset: insn.k,
                            }
                        })?),
                        (BPF_MEM, BPF_W) => mem.get(insn.k as usize).copied().ok_or(
                            SeccompError::InvalidScratchSlot {
                                index: pc,
                                slot: insn.k,
                            },
                        )?,
                        _ => {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: pc,
                                code: insn.code,
                            });
                        }
                    };
                    pc = pc.saturating_add(1);
                }
                BPF_LDX => {
                    let mode = insn.code & BPF_MODE_MASK;
                    let size = insn.code & BPF_SIZE_MASK;
                    x = match (mode, size) {
                        (BPF_IMM, BPF_W) => insn.k,
                        (BPF_MEM, BPF_W) => mem.get(insn.k as usize).copied().ok_or(
                            SeccompError::InvalidScratchSlot {
                                index: pc,
                                slot: insn.k,
                            },
                        )?,
                        _ => {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: pc,
                                code: insn.code,
                            });
                        }
                    };
                    pc = pc.saturating_add(1);
                }
                BPF_ST => {
                    if insn.code != BPF_ST {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: pc,
                            code: insn.code,
                        });
                    }
                    let slot =
                        mem.get_mut(insn.k as usize)
                            .ok_or(SeccompError::InvalidScratchSlot {
                                index: pc,
                                slot: insn.k,
                            })?;
                    *slot = a;
                    pc = pc.saturating_add(1);
                }
                BPF_STX => {
                    if insn.code != BPF_STX {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: pc,
                            code: insn.code,
                        });
                    }
                    let slot =
                        mem.get_mut(insn.k as usize)
                            .ok_or(SeccompError::InvalidScratchSlot {
                                index: pc,
                                slot: insn.k,
                            })?;
                    *slot = x;
                    pc = pc.saturating_add(1);
                }
                BPF_ALU => {
                    let op = insn.code & BPF_OP_MASK;
                    let src = insn.code & BPF_SRC_MASK;
                    if op == BPF_NEG && src != BPF_K {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: pc,
                            code: insn.code,
                        });
                    }
                    let rhs = if src == BPF_X { x } else { insn.k };
                    a = match op {
                        BPF_ADD => a.wrapping_add(rhs),
                        BPF_SUB => a.wrapping_sub(rhs),
                        BPF_MUL => a.wrapping_mul(rhs),
                        BPF_DIV => a
                            .checked_div(rhs)
                            .ok_or(SeccompError::DivisionByZero { index: pc })?,
                        BPF_MOD => a
                            .checked_rem(rhs)
                            .ok_or(SeccompError::DivisionByZero { index: pc })?,
                        BPF_OR => a | rhs,
                        BPF_AND => a & rhs,
                        BPF_XOR => a ^ rhs,
                        BPF_LSH => a.wrapping_shl(rhs),
                        BPF_RSH => a.wrapping_shr(rhs),
                        BPF_NEG => a.wrapping_neg(),
                        _ => {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: pc,
                                code: insn.code,
                            });
                        }
                    };
                    pc = pc.saturating_add(1);
                }
                BPF_JMP => {
                    let op = insn.code & BPF_OP_MASK;
                    let next_base = pc
                        .checked_add(1)
                        .ok_or(SeccompError::JumpOutOfBounds { index: pc })?;
                    let target = if op == BPF_JA {
                        if insn.code != (BPF_JMP | BPF_JA) {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: pc,
                                code: insn.code,
                            });
                        }
                        if insn.k > i32::MAX as u32 {
                            return Err(SeccompError::BackwardJump { index: pc });
                        }
                        next_base
                            .checked_add(insn.k as usize)
                            .ok_or(SeccompError::JumpOutOfBounds { index: pc })?
                    } else {
                        let rhs = if (insn.code & BPF_SRC_MASK) == BPF_X {
                            x
                        } else {
                            insn.k
                        };
                        let taken = match op {
                            BPF_JEQ => a == rhs,
                            BPF_JGT => a > rhs,
                            BPF_JGE => a >= rhs,
                            BPF_JSET => (a & rhs) != 0,
                            _ => {
                                return Err(SeccompError::UnsupportedInstruction {
                                    index: pc,
                                    code: insn.code,
                                });
                            }
                        };
                        let rel = if taken {
                            insn.jt as usize
                        } else {
                            insn.jf as usize
                        };
                        next_base
                            .checked_add(rel)
                            .ok_or(SeccompError::JumpOutOfBounds { index: pc })?
                    };
                    if target >= self.len {
                        return Err(SeccompError::JumpOutOfBounds { index: pc });
                    }
                    pc = target;
                }
                BPF_RET => {
                    let raw = match insn.code {
                        c if c == (BPF_RET | BPF_K) => insn.k,
                        c if c == (BPF_RET | BPF_A) => a,
                        _ => {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: pc,
                                code: insn.code,
                            });
                        }
                    };
                    return Ok(SeccompAction::from_raw(raw));
                }
                BPF_MISC => {
                    match insn.code {
                        c if c == (BPF_MISC | BPF_TAX) => x = a,
                        c if c == (BPF_MISC | BPF_TXA) => a = x,
                        _ => {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: pc,
                                code: insn.code,
                            });
                        }
                    }
                    pc = pc.saturating_add(1);
                }
                _ => {
                    return Err(SeccompError::UnsupportedInstruction {
                        index: pc,
                        code: insn.code,
                    });
                }
            }
        }

        Err(SeccompError::MissingReturn)
    }

    /// Execute the filter, failing closed to [`SeccompAction::KillProcess`] on any runtime error
    /// (such as `DIV_X` / `MOD_X` by zero).
    #[must_use]
    pub fn evaluate_fail_closed(&self, data: &SeccompData) -> SeccompAction {
        match self.evaluate(data) {
            Ok(action) => action,
            Err(_) => SeccompAction::KillProcess,
        }
    }
}

/// Statically verify a classic-BPF seccomp program before installation.
pub fn validate_program(program: &[BpfInsn]) -> Result<(), SeccompError> {
    if program.is_empty() {
        return Err(SeccompError::EmptyFilter);
    }
    if program.len() > MAX_FILTER_INSNS {
        return Err(SeccompError::TooManyInstructions);
    }

    let mut i = 0usize;
    while i < program.len() {
        let Some(&insn) = program.get(i) else {
            break;
        };
        if (insn.code & 0xff00) != 0 {
            return Err(SeccompError::UnsupportedInstruction {
                index: i,
                code: insn.code,
            });
        }
        let class = insn.code & BPF_CLASS_MASK;
        match class {
            BPF_LD => {
                let mode = insn.code & BPF_MODE_MASK;
                let size = insn.code & BPF_SIZE_MASK;
                match (mode, size) {
                    (BPF_IMM, BPF_W) => {}
                    (BPF_ABS, BPF_W) => check_data_range(i, insn.k, 4)?,
                    (BPF_ABS, BPF_H) => check_data_range(i, insn.k, 2)?,
                    (BPF_ABS, BPF_B) => check_data_range(i, insn.k, 1)?,
                    (BPF_MEM, BPF_W) => check_scratch_slot(i, insn.k)?,
                    _ => {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: i,
                            code: insn.code,
                        });
                    }
                }
            }
            BPF_LDX => {
                let mode = insn.code & BPF_MODE_MASK;
                let size = insn.code & BPF_SIZE_MASK;
                match (mode, size) {
                    (BPF_IMM, BPF_W) => {}
                    (BPF_MEM, BPF_W) => check_scratch_slot(i, insn.k)?,
                    _ => {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: i,
                            code: insn.code,
                        });
                    }
                }
            }
            BPF_ST | BPF_STX => {
                if insn.code != class {
                    return Err(SeccompError::UnsupportedInstruction {
                        index: i,
                        code: insn.code,
                    });
                }
                check_scratch_slot(i, insn.k)?;
            }
            BPF_ALU => {
                let op = insn.code & BPF_OP_MASK;
                let src = insn.code & BPF_SRC_MASK;
                match op {
                    BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_LSH | BPF_RSH
                    | BPF_XOR => {}
                    BPF_NEG => {
                        if src != BPF_K {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: i,
                                code: insn.code,
                            });
                        }
                    }
                    BPF_DIV | BPF_MOD => {
                        if src == BPF_K && insn.k == 0 {
                            return Err(SeccompError::DivisionByZero { index: i });
                        }
                    }
                    _ => {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: i,
                            code: insn.code,
                        });
                    }
                }
            }
            BPF_JMP => {
                let op = insn.code & BPF_OP_MASK;
                let next_base = i
                    .checked_add(1)
                    .ok_or(SeccompError::JumpOutOfBounds { index: i })?;
                if op == BPF_JA {
                    if insn.code != (BPF_JMP | BPF_JA) {
                        return Err(SeccompError::UnsupportedInstruction {
                            index: i,
                            code: insn.code,
                        });
                    }
                    // Reject high-bit-set offsets that would encode a negative/backward jump.
                    if insn.k > i32::MAX as u32 {
                        return Err(SeccompError::BackwardJump { index: i });
                    }
                    let target = next_base
                        .checked_add(insn.k as usize)
                        .ok_or(SeccompError::JumpOutOfBounds { index: i })?;
                    if target >= program.len() {
                        return Err(SeccompError::JumpOutOfBounds { index: i });
                    }
                } else {
                    match op {
                        BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {}
                        _ => {
                            return Err(SeccompError::UnsupportedInstruction {
                                index: i,
                                code: insn.code,
                            });
                        }
                    }
                    let jt_target = next_base
                        .checked_add(insn.jt as usize)
                        .ok_or(SeccompError::JumpOutOfBounds { index: i })?;
                    let jf_target = next_base
                        .checked_add(insn.jf as usize)
                        .ok_or(SeccompError::JumpOutOfBounds { index: i })?;
                    if jt_target >= program.len() || jf_target >= program.len() {
                        return Err(SeccompError::JumpOutOfBounds { index: i });
                    }
                }
            }
            BPF_RET => {
                if insn.code != (BPF_RET | BPF_K) && insn.code != (BPF_RET | BPF_A) {
                    return Err(SeccompError::UnsupportedInstruction {
                        index: i,
                        code: insn.code,
                    });
                }
            }
            BPF_MISC => {
                if insn.code != (BPF_MISC | BPF_TAX) && insn.code != (BPF_MISC | BPF_TXA) {
                    return Err(SeccompError::UnsupportedInstruction {
                        index: i,
                        code: insn.code,
                    });
                }
            }
            _ => {
                return Err(SeccompError::UnsupportedInstruction {
                    index: i,
                    code: insn.code,
                });
            }
        }
        i = i.saturating_add(1);
    }

    let Some(last) = program.last() else {
        return Err(SeccompError::EmptyFilter);
    };
    if (last.code & BPF_CLASS_MASK) != BPF_RET {
        return Err(SeccompError::MissingReturn);
    }

    Ok(())
}

fn check_data_range(index: usize, offset: u32, width: usize) -> Result<(), SeccompError> {
    let end = (offset as usize)
        .checked_add(width)
        .ok_or(SeccompError::InvalidDataOffset { index, offset })?;
    if end > SECCOMP_DATA_LEN {
        return Err(SeccompError::InvalidDataOffset { index, offset });
    }
    Ok(())
}

fn check_scratch_slot(index: usize, slot: u32) -> Result<(), SeccompError> {
    if (slot as usize) >= BPF_MEMWORDS {
        return Err(SeccompError::InvalidScratchSlot { index, slot });
    }
    Ok(())
}

/// Per-thread seccomp state supporting strict mode and stacked classic-BPF filters.
#[derive(Debug, Clone)]
pub struct SeccompStack {
    mode: SeccompMode,
    strict: StrictSyscalls,
    filters: [Option<SeccompFilter>; MAX_STACK_FILTERS],
    count: usize,
    total_insns: usize,
    no_new_privs: bool,
}

impl Default for SeccompStack {
    fn default() -> Self {
        Self::new()
    }
}

impl SeccompStack {
    /// Create a disabled [`SeccompStack`] configured for Linux `x86_64` strict-mode syscalls.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_strict_syscalls(StrictSyscalls::X86_64)
    }

    /// Create a disabled [`SeccompStack`] with custom architecture strict-mode syscall numbers.
    #[must_use]
    pub const fn with_strict_syscalls(strict: StrictSyscalls) -> Self {
        Self {
            mode: SeccompMode::Disabled,
            strict,
            filters: [None; MAX_STACK_FILTERS],
            count: 0,
            total_insns: 0,
            no_new_privs: false,
        }
    }

    /// Current seccomp mode.
    #[must_use]
    pub const fn mode(&self) -> SeccompMode {
        self.mode
    }

    /// Number of installed BPF filters.
    #[must_use]
    pub const fn filter_count(&self) -> usize {
        self.count
    }

    /// Cumulative instruction count across all installed filters.
    #[must_use]
    pub const fn total_instructions(&self) -> usize {
        self.total_insns
    }

    /// Returns `true` if `PR_SET_NO_NEW_PRIVS` has been latched on this stack.
    #[must_use]
    pub const fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }

    /// Irreversibly enables `PR_SET_NO_NEW_PRIVS` for filter installation checks.
    pub fn set_no_new_privs(&mut self) {
        self.no_new_privs = true;
    }

    /// Verifies structural invariants of the seccomp stack.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if self.count > MAX_STACK_FILTERS || self.total_insns > MAX_TOTAL_STACK_INSNS {
            return false;
        }
        match self.mode {
            SeccompMode::Disabled | SeccompMode::Strict => {
                if self.count != 0 || self.total_insns != 0 {
                    return false;
                }
            }
            SeccompMode::Filter => {
                if self.count == 0 {
                    return false;
                }
            }
        }
        let mut sum: usize = 0;
        let mut i: usize = 0;
        while i < self.count {
            match self.filters.get(i) {
                Some(Some(filter)) => {
                    sum = sum.saturating_add(filter.len());
                }
                _ => return false,
            }
            i = i.saturating_add(1);
        }
        sum == self.total_insns
    }

    /// Computes a deterministic FNV-1a 64-bit hash over mode, flags, and filters.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mode_byte = match self.mode {
            SeccompMode::Disabled => 0u8,
            SeccompMode::Strict => 1u8,
            SeccompMode::Filter => 2u8,
        };
        h = fnv1a_byte(h, mode_byte);
        h = fnv1a_byte(h, u8::from(self.no_new_privs));
        h = fnv1a_u64(h, self.count as u64);
        h = fnv1a_u64(h, self.total_insns as u64);
        let mut i = 0usize;
        while i < self.count {
            if let Some(Some(filter)) = self.filters.get(i) {
                h = fnv1a_u64(h, filter.len() as u64);
                let mut j = 0usize;
                while j < filter.len() {
                    if let Some(insn) = filter.insns.get(j) {
                        h = fnv1a_u64(h, u64::from(insn.code));
                        h = fnv1a_byte(h, insn.jt);
                        h = fnv1a_byte(h, insn.jf);
                        h = fnv1a_u64(h, u64::from(insn.k));
                    }
                    j = j.saturating_add(1);
                }
            }
            i = i.saturating_add(1);
        }
        h
    }

    /// Enable strict mode (only `read`, `write`, `exit`, `sigreturn` allowed).
    pub fn enable_strict(&mut self) -> Result<(), SeccompError> {
        match self.mode {
            SeccompMode::Disabled | SeccompMode::Strict => {
                self.mode = SeccompMode::Strict;
                Ok(())
            }
            SeccompMode::Filter => Err(SeccompError::InvalidModeTransition),
        }
    }

    /// Push a validated classic-BPF filter after enforcing Linux's
    /// `PR_SET_NO_NEW_PRIVS` or `CAP_SYS_ADMIN` installation requirement.
    pub fn push_filter_checked(
        &mut self,
        filter: SeccompFilter,
        has_cap_sys_admin: bool,
    ) -> Result<(), SeccompError> {
        if !self.no_new_privs && !has_cap_sys_admin {
            return Err(SeccompError::NoNewPrivsRequired);
        }
        self.push_filter(filter)
    }

    /// Push a validated classic-BPF filter onto the stack, entering filter mode if disabled.
    ///
    /// Enforces [`MAX_STACK_FILTERS`] and the cumulative [`MAX_TOTAL_STACK_INSNS`] budget.
    pub fn push_filter(&mut self, filter: SeccompFilter) -> Result<(), SeccompError> {
        if self.mode == SeccompMode::Strict {
            return Err(SeccompError::InvalidModeTransition);
        }
        if self.count >= MAX_STACK_FILTERS {
            return Err(SeccompError::FilterStackFull);
        }
        let next_total = self
            .total_insns
            .checked_add(filter.len())
            .ok_or(SeccompError::TotalInstructionLimitExceeded)?;
        if next_total > MAX_TOTAL_STACK_INSNS {
            return Err(SeccompError::TotalInstructionLimitExceeded);
        }
        if let Some(slot) = self.filters.get_mut(self.count) {
            *slot = Some(filter);
            self.count = self.count.saturating_add(1);
            self.total_insns = next_total;
            self.mode = SeccompMode::Filter;
            Ok(())
        } else {
            Err(SeccompError::FilterStackFull)
        }
    }

    /// Evaluate the active policy against `data`.
    ///
    /// In filter mode, every installed filter is evaluated from newest to oldest
    /// (matching Linux `kernel/seccomp.c`) and the most restrictive [`SeccompAction`]
    /// is returned; on equal severity class, the newest filter wins. Inconsistent
    /// filter stacks fail closed with [`SeccompError::InvalidStackState`].
    pub fn evaluate(&self, data: &SeccompData) -> Result<SeccompAction, SeccompError> {
        match self.mode {
            SeccompMode::Disabled => Ok(SeccompAction::Allow),
            SeccompMode::Strict => Ok(self.strict.evaluate(data.nr)),
            SeccompMode::Filter => {
                if self.count == 0 {
                    return Err(SeccompError::InvalidStackState);
                }
                let mut result = SeccompAction::Allow;
                let mut i = self.count;
                while i > 0 {
                    i = i.saturating_sub(1);
                    match self.filters.get(i) {
                        Some(Some(filter)) => {
                            let action = filter.evaluate(data)?;
                            result = result.most_restrictive(action);
                        }
                        _ => return Err(SeccompError::InvalidStackState),
                    }
                }
                Ok(result)
            }
        }
    }

    /// Evaluate the active policy, failing closed to [`SeccompAction::KillProcess`]
    /// on any validation, runtime, or stack-state error.
    #[must_use]
    pub fn evaluate_fail_closed(&self, data: &SeccompData) -> SeccompAction {
        match self.evaluate(data) {
            Ok(action) => action,
            Err(_) => SeccompAction::KillProcess,
        }
    }
}

const fn fnv1a_byte(h: u64, byte: u8) -> u64 {
    (h ^ byte as u64).wrapping_mul(0x0100_0000_01b3)
}

fn fnv1a_u64(mut h: u64, val: u64) -> u64 {
    for byte in val.to_le_bytes() {
        h = fnv1a_byte(h, byte);
    }
    h
}
