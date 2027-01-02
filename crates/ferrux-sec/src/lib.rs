//! Deterministic Linux security primitives for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementations of:
//! - Capability bitsets ([`Cap`], [`CapSet`], [`ProcessCaps`]) covering effective, permitted,
//!   inheritable, and bounding sets with `execve`-style transformation rules.
//! - A bounded classic BPF-style seccomp filter evaluator ([`SeccompData`], [`SeccompAction`],
//!   [`BpfInsn`], [`SeccompFilter`], [`SeccompState`]) guaranteeing forward-only, loop-free
//!   termination with `Allow`, `Errno`, `Kill`, and `Trace` actions.
//! - A minimal Linux Security Module (LSM) hook policy trait ([`LsmHook`], [`LsmDecision`],
//!   [`LsmPolicy`]) with [`DefaultAllowPolicy`] and [`StrictPolicy`].
//! - Deterministic state hashing (`hash_state`) and structural invariant checking
//!   (`verify_invariants`) across all security state types.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid, Uid};

/// Highest supported Linux capability number (`CAP_LAST_CAP`).
pub const MAX_CAP: u8 = 40;

/// Bitmask covering all valid capabilities `0..=MAX_CAP`.
pub const ALL_CAPS_MASK: u64 = (1u64 << (MAX_CAP as u32 + 1)) - 1;

/// Default maximum number of BPF instructions in a single [`SeccompFilter`].
pub const DEFAULT_SECCOMP_MAX_INSNS: usize = 64;

/// Default maximum number of stacked filters in a [`SeccompState`].
pub const DEFAULT_SECCOMP_MAX_FILTERS: usize = 8;

/// Byte length of the Linux `struct seccomp_data` ABI layout.
pub const SECCOMP_DATA_LEN: u32 = 64;

/// Linux POSIX capability identifiers (`include/uapi/linux/capability.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Cap {
    CapChown = 0,
    CapDacOverride = 1,
    CapDacReadSearch = 2,
    CapFowner = 3,
    CapFsetid = 4,
    CapKill = 5,
    CapSetgid = 6,
    CapSetuid = 7,
    CapSetpcap = 8,
    CapLinuxImmutable = 9,
    CapNetBindService = 10,
    CapNetBroadcast = 11,
    CapNetAdmin = 12,
    CapNetRaw = 13,
    CapIpcLock = 14,
    CapIpcOwner = 15,
    CapSysModule = 16,
    CapSysRawio = 17,
    CapSysChroot = 18,
    CapSysPtrace = 19,
    CapSysPacct = 20,
    CapSysAdmin = 21,
    CapSysBoot = 22,
    CapSysNice = 23,
    CapSysResource = 24,
    CapSysTime = 25,
    CapSysTtyConfig = 26,
    CapMknod = 27,
    CapLease = 28,
    CapAuditWrite = 29,
    CapAuditControl = 30,
    CapSetfcap = 31,
    CapMacOverride = 32,
    CapMacAdmin = 33,
    CapSyslog = 34,
    CapWakeAlarm = 35,
    CapBlockSuspend = 36,
    CapAuditRead = 37,
    CapPerfmon = 38,
    CapBpf = 39,
    CapCheckpointRestore = 40,
}

impl Cap {
    /// Converts a raw Linux capability number (`0..=40`) into a [`Cap`].
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::CapChown),
            1 => Ok(Self::CapDacOverride),
            2 => Ok(Self::CapDacReadSearch),
            3 => Ok(Self::CapFowner),
            4 => Ok(Self::CapFsetid),
            5 => Ok(Self::CapKill),
            6 => Ok(Self::CapSetgid),
            7 => Ok(Self::CapSetuid),
            8 => Ok(Self::CapSetpcap),
            9 => Ok(Self::CapLinuxImmutable),
            10 => Ok(Self::CapNetBindService),
            11 => Ok(Self::CapNetBroadcast),
            12 => Ok(Self::CapNetAdmin),
            13 => Ok(Self::CapNetRaw),
            14 => Ok(Self::CapIpcLock),
            15 => Ok(Self::CapIpcOwner),
            16 => Ok(Self::CapSysModule),
            17 => Ok(Self::CapSysRawio),
            18 => Ok(Self::CapSysChroot),
            19 => Ok(Self::CapSysPtrace),
            20 => Ok(Self::CapSysPacct),
            21 => Ok(Self::CapSysAdmin),
            22 => Ok(Self::CapSysBoot),
            23 => Ok(Self::CapSysNice),
            24 => Ok(Self::CapSysResource),
            25 => Ok(Self::CapSysTime),
            26 => Ok(Self::CapSysTtyConfig),
            27 => Ok(Self::CapMknod),
            28 => Ok(Self::CapLease),
            29 => Ok(Self::CapAuditWrite),
            30 => Ok(Self::CapAuditControl),
            31 => Ok(Self::CapSetfcap),
            32 => Ok(Self::CapMacOverride),
            33 => Ok(Self::CapMacAdmin),
            34 => Ok(Self::CapSyslog),
            35 => Ok(Self::CapWakeAlarm),
            36 => Ok(Self::CapBlockSuspend),
            37 => Ok(Self::CapAuditRead),
            38 => Ok(Self::CapPerfmon),
            39 => Ok(Self::CapBpf),
            40 => Ok(Self::CapCheckpointRestore),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the single-bit mask corresponding to this capability.
    #[must_use]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }

    /// Returns whether this capability is restricted under [`StrictPolicy`].
    #[must_use]
    pub const fn is_strict_restricted(self) -> bool {
        matches!(
            self,
            Self::CapSysModule
                | Self::CapSysRawio
                | Self::CapSysPtrace
                | Self::CapSysAdmin
                | Self::CapSysBoot
                | Self::CapMacOverride
                | Self::CapMacAdmin
                | Self::CapBpf
        )
    }
}

/// 64-bit Linux capability bitset constrained to `0..=MAX_CAP`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CapSet(u64);

impl CapSet {
    /// Returns an empty capability set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns a capability set containing all supported capabilities (`0..=MAX_CAP`).
    #[must_use]
    pub const fn all() -> Self {
        Self(ALL_CAPS_MASK)
    }

    /// Constructs a [`CapSet`] from a raw bitmask, rejecting unknown bits above [`MAX_CAP`].
    pub const fn from_raw(raw: u64) -> Result<Self, Errno> {
        if (raw & !ALL_CAPS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    /// Returns the underlying raw bitmask.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` if no capabilities are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the number of capabilities currently set.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Returns `true` if `cap` is present in this set.
    #[must_use]
    pub const fn contains(self, cap: Cap) -> bool {
        (self.0 & cap.bit()) != 0
    }

    /// Inserts `cap` into this set.
    pub const fn insert(&mut self, cap: Cap) {
        self.0 |= cap.bit();
    }

    /// Removes `cap` from this set.
    pub const fn remove(&mut self, cap: Cap) {
        self.0 &= !cap.bit();
    }

    /// Returns `true` if every capability in `self` is also present in `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }

    /// Returns the union of two capability sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the intersection of two capability sets.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns capabilities present in `self` but not in `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Verifies that no bits outside `ALL_CAPS_MASK` are set.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.0 & !ALL_CAPS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the deterministic representation of this set into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.0);
    }
}

/// Per-process Linux capability state across effective, permitted, inheritable, and bounding sets.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ProcessCaps {
    effective: CapSet,
    permitted: CapSet,
    inheritable: CapSet,
    bounding: CapSet,
}

impl Default for ProcessCaps {
    fn default() -> Self {
        Self::unprivileged()
    }
}

impl ProcessCaps {
    /// Creates a new [`ProcessCaps`], enforcing `effective ⊆ permitted` and valid bitmasks.
    pub const fn new(
        effective: CapSet,
        permitted: CapSet,
        inheritable: CapSet,
        bounding: CapSet,
    ) -> Result<Self, Errno> {
        let caps = Self {
            effective,
            permitted,
            inheritable,
            bounding,
        };
        if let Err(err) = caps.verify_invariants() {
            return Err(err);
        }
        Ok(caps)
    }

    /// Returns default unprivileged credentials: empty E/P/I and full bounding set.
    #[must_use]
    pub const fn unprivileged() -> Self {
        Self {
            effective: CapSet::empty(),
            permitted: CapSet::empty(),
            inheritable: CapSet::empty(),
            bounding: CapSet::all(),
        }
    }

    /// Returns fully privileged credentials: full E/P/I/B sets.
    #[must_use]
    pub const fn privileged() -> Self {
        Self {
            effective: CapSet::all(),
            permitted: CapSet::all(),
            inheritable: CapSet::all(),
            bounding: CapSet::all(),
        }
    }

    /// Returns the effective capability set.
    #[must_use]
    pub const fn effective(&self) -> CapSet {
        self.effective
    }

    /// Returns the permitted capability set.
    #[must_use]
    pub const fn permitted(&self) -> CapSet {
        self.permitted
    }

    /// Returns the inheritable capability set.
    #[must_use]
    pub const fn inheritable(&self) -> CapSet {
        self.inheritable
    }

    /// Returns the capability bounding set.
    #[must_use]
    pub const fn bounding(&self) -> CapSet {
        self.bounding
    }

    /// Returns `true` if `cap` is active in the effective set.
    #[must_use]
    pub const fn has_effective(&self, cap: Cap) -> bool {
        self.effective.contains(cap)
    }

    /// Raises `cap` into the effective set if it is present in the permitted set.
    pub const fn raise_effective(&mut self, cap: Cap) -> Result<(), Errno> {
        if !self.permitted.contains(cap) {
            return Err(Errno::Eperm);
        }
        self.effective.insert(cap);
        Ok(())
    }

    /// Drops `cap` from the effective set without removing it from permitted.
    pub const fn drop_effective(&mut self, cap: Cap) {
        self.effective.remove(cap);
    }

    /// Drops `cap` from both the permitted and effective sets.
    pub const fn drop_permitted(&mut self, cap: Cap) {
        self.permitted.remove(cap);
        self.effective.remove(cap);
    }

    /// Drops `cap` from the bounding set (requires `CAP_SETPCAP` in effective set).
    pub const fn drop_bounding(&mut self, cap: Cap) -> Result<(), Errno> {
        if !self.effective.contains(Cap::CapSetpcap) {
            return Err(Errno::Eperm);
        }
        self.bounding.remove(cap);
        Ok(())
    }

    /// Updates the inheritable set according to Linux `capset(2)` rules.
    ///
    /// Without `CAP_SETPCAP`, the new inheritable set must be a subset of
    /// `self.inheritable ∪ self.permitted`. With `CAP_SETPCAP`, it must be a subset of
    /// `self.inheritable ∪ self.permitted ∪ self.bounding`.
    pub const fn set_inheritable(&mut self, next: CapSet) -> Result<(), Errno> {
        if let Err(err) = next.verify_invariants() {
            return Err(err);
        }
        let allowed = if self.effective.contains(Cap::CapSetpcap) {
            self.inheritable.union(self.permitted).union(self.bounding)
        } else {
            self.inheritable.union(self.permitted)
        };
        if !next.is_subset_of(allowed) {
            return Err(Errno::Eperm);
        }
        self.inheritable = next;
        Ok(())
    }

    /// Applies Linux `execve(2)` file-capability transformation rules.
    ///
    /// Computes:
    /// - `P' = (P_inheritable & F_inheritable) | (F_permitted & P_bounding)`
    /// - `E' = P'` if `file_effective`, otherwise empty
    /// - `I' = P_inheritable`
    /// - `B' = P_bounding`
    pub const fn exec_transform(
        &mut self,
        file_permitted: CapSet,
        file_inheritable: CapSet,
        file_effective: bool,
    ) -> Result<(), Errno> {
        if let Err(err) = file_permitted.verify_invariants() {
            return Err(err);
        }
        if let Err(err) = file_inheritable.verify_invariants() {
            return Err(err);
        }
        let next_permitted = self
            .inheritable
            .intersection(file_inheritable)
            .union(file_permitted.intersection(self.bounding));
        let next_effective = if file_effective {
            next_permitted
        } else {
            CapSet::empty()
        };
        self.permitted = next_permitted;
        self.effective = next_effective;
        Ok(())
    }

    /// Verifies that all sets contain only valid bits and `effective ⊆ permitted`.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if let Err(err) = self.effective.verify_invariants() {
            return Err(err);
        }
        if let Err(err) = self.permitted.verify_invariants() {
            return Err(err);
        }
        if let Err(err) = self.inheritable.verify_invariants() {
            return Err(err);
        }
        if let Err(err) = self.bounding.verify_invariants() {
            return Err(err);
        }
        if !self.effective.is_subset_of(self.permitted) {
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Feeds all four capability sets into `hasher` in canonical order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.effective.hash_state(hasher);
        self.permitted.hash_state(hasher);
        self.inheritable.hash_state(hasher);
        self.bounding.hash_state(hasher);
    }
}

/// Supported Linux `AUDIT_ARCH_*` values for [`SeccompData`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SeccompArch {
    X86_64 = 0xc000_003e,
    Aarch64 = 0xc000_00b7,
    Riscv64 = 0xc000_00f3,
}

impl SeccompArch {
    /// Returns the raw `AUDIT_ARCH_*` identifier.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self as u32
    }
}

/// Syscall inspection record passed to a [`SeccompFilter`], mirroring Linux `struct seccomp_data`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: SeccompArch,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    /// Byte offset of `nr`.
    pub const OFFSET_NR: u32 = 0;
    /// Byte offset of `arch`.
    pub const OFFSET_ARCH: u32 = 4;
    /// Byte offset of the low 32 bits of `instruction_pointer`.
    pub const OFFSET_IP_LO: u32 = 8;
    /// Byte offset of the high 32 bits of `instruction_pointer`.
    pub const OFFSET_IP_HI: u32 = 12;
    /// Byte offset of `args[0]` low 32 bits.
    pub const OFFSET_ARGS: u32 = 16;

    /// Loads a 4-byte aligned 32-bit word from the `struct seccomp_data` ABI layout.
    pub fn load_word(&self, offset: u32) -> Result<u32, Errno> {
        if (offset & 0x3) != 0 || offset >= SECCOMP_DATA_LEN {
            return Err(Errno::Einval);
        }
        match offset {
            0 => Ok(self.nr),
            4 => Ok(self.arch.raw()),
            8 => Ok(self.instruction_pointer as u32),
            12 => Ok((self.instruction_pointer >> 32) as u32),
            16..=60 => {
                let rel = offset.wrapping_sub(16);
                let arg_idx = (rel / 8) as usize;
                let high = !rel.is_multiple_of(8);
                let arg = self.args.get(arg_idx).copied().ok_or(Errno::Einval)?;
                if high {
                    Ok((arg >> 32) as u32)
                } else {
                    Ok(arg as u32)
                }
            }
            _ => Err(Errno::Einval),
        }
    }
}

/// Outcome returned by evaluating a [`SeccompFilter`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SeccompAction {
    /// Allow the syscall to proceed.
    Allow,
    /// Fail the syscall with the specified [`Errno`].
    Errno(Errno),
    /// Terminate the calling task immediately.
    Kill,
    /// Notify a tracer with the specified 16-bit data tag.
    Trace(u16),
}

impl SeccompAction {
    /// Returns the Linux precedence rank (higher value takes precedence when stacking filters).
    ///
    /// Ordering: `Kill (3) > Errno (2) > Trace (1) > Allow (0)`.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Trace(_) => 1,
            Self::Errno(_) => 2,
            Self::Kill => 3,
        }
    }

    /// Combines two actions by keeping the higher-severity outcome.
    ///
    /// On equal severity (`Errno` vs `Errno`, `Trace` vs `Trace`), the first action wins.
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }

    /// Encodes the action deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        match *self {
            Self::Allow => {
                hasher.write_u32(0);
                hasher.write_u32(0);
            }
            Self::Trace(tag) => {
                hasher.write_u32(1);
                hasher.write_u32(u32::from(tag));
            }
            Self::Errno(err) => {
                hasher.write_u32(2);
                hasher.write_u32(err as i32 as u32);
            }
            Self::Kill => {
                hasher.write_u32(3);
                hasher.write_u32(0);
            }
        }
    }
}

/// Safe, forward-only classic BPF instruction subset for seccomp filter evaluation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum BpfInsn {
    /// `A = seccomp_data.load_word(offset)`
    LoadAbs { offset: u32 },
    /// `A = value`
    LoadImm { value: u32 },
    /// `A = A.wrapping_add(value)`
    AddImm { value: u32 },
    /// `A = A.wrapping_sub(value)`
    SubImm { value: u32 },
    /// `A &= value`
    AndImm { value: u32 },
    /// `A |= value`
    OrImm { value: u32 },
    /// `A ^= value`
    XorImm { value: u32 },
    /// `A = A.wrapping_shl(shift)`
    LshImm { shift: u32 },
    /// `A = A.wrapping_shr(shift)`
    RshImm { shift: u32 },
    /// Jump forward by `jt` (plus 1) if `A == imm`, else `jf` (plus 1).
    JumpEq { imm: u32, jt: u8, jf: u8 },
    /// Jump forward by `jt` (plus 1) if `A > imm`, else `jf` (plus 1).
    JumpGt { imm: u32, jt: u8, jf: u8 },
    /// Jump forward by `jt` (plus 1) if `A >= imm`, else `jf` (plus 1).
    JumpGe { imm: u32, jt: u8, jf: u8 },
    /// Jump forward by `jt` (plus 1) if `(A & imm) != 0`, else `jf` (plus 1).
    JumpSet { imm: u32, jt: u8, jf: u8 },
    /// Unconditional forward jump by `offset` (plus 1).
    JumpAlways { offset: u8 },
    /// Return a fixed [`SeccompAction`].
    Ret(SeccompAction),
}

impl Default for BpfInsn {
    fn default() -> Self {
        Self::Ret(SeccompAction::Allow)
    }
}

impl BpfInsn {
    /// Feeds a canonical encoding of this instruction into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        match *self {
            Self::LoadAbs { offset } => {
                hasher.write_u32(1);
                hasher.write_u32(offset);
            }
            Self::LoadImm { value } => {
                hasher.write_u32(2);
                hasher.write_u32(value);
            }
            Self::AddImm { value } => {
                hasher.write_u32(3);
                hasher.write_u32(value);
            }
            Self::SubImm { value } => {
                hasher.write_u32(4);
                hasher.write_u32(value);
            }
            Self::AndImm { value } => {
                hasher.write_u32(5);
                hasher.write_u32(value);
            }
            Self::OrImm { value } => {
                hasher.write_u32(6);
                hasher.write_u32(value);
            }
            Self::XorImm { value } => {
                hasher.write_u32(7);
                hasher.write_u32(value);
            }
            Self::LshImm { shift } => {
                hasher.write_u32(8);
                hasher.write_u32(shift);
            }
            Self::RshImm { shift } => {
                hasher.write_u32(9);
                hasher.write_u32(shift);
            }
            Self::JumpEq { imm, jt, jf } => {
                hasher.write_u32(10);
                hasher.write_u32(imm);
                hasher.write_u32(u32::from(jt));
                hasher.write_u32(u32::from(jf));
            }
            Self::JumpGt { imm, jt, jf } => {
                hasher.write_u32(11);
                hasher.write_u32(imm);
                hasher.write_u32(u32::from(jt));
                hasher.write_u32(u32::from(jf));
            }
            Self::JumpGe { imm, jt, jf } => {
                hasher.write_u32(12);
                hasher.write_u32(imm);
                hasher.write_u32(u32::from(jt));
                hasher.write_u32(u32::from(jf));
            }
            Self::JumpSet { imm, jt, jf } => {
                hasher.write_u32(13);
                hasher.write_u32(imm);
                hasher.write_u32(u32::from(jt));
                hasher.write_u32(u32::from(jf));
            }
            Self::JumpAlways { offset } => {
                hasher.write_u32(14);
                hasher.write_u32(u32::from(offset));
            }
            Self::Ret(action) => {
                hasher.write_u32(15);
                action.hash_state(hasher);
            }
        }
    }
}

/// Bounded, validated seccomp-BPF filter program.
///
/// Validation ensures:
/// - Program is non-empty and fits within `MAX_INSNS`.
/// - Every `LoadAbs` offset is 4-byte aligned and `< SECCOMP_DATA_LEN`.
/// - Every jump advances strictly forward and lands within `0..len`.
/// - The last instruction is a `Ret(_)`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SeccompFilter<const MAX_INSNS: usize = DEFAULT_SECCOMP_MAX_INSNS> {
    insns: [BpfInsn; MAX_INSNS],
    len: usize,
}

impl<const MAX_INSNS: usize> Default for SeccompFilter<MAX_INSNS> {
    fn default() -> Self {
        Self::allow_all()
    }
}

impl<const MAX_INSNS: usize> SeccompFilter<MAX_INSNS> {
    /// Returns a trivial filter that allows every syscall.
    #[must_use]
    pub const fn allow_all() -> Self {
        Self {
            insns: [BpfInsn::Ret(SeccompAction::Allow); MAX_INSNS],
            len: if MAX_INSNS > 0 { 1 } else { 0 },
        }
    }

    /// Validates and compiles a slice of [`BpfInsn`] into a bounded [`SeccompFilter`].
    pub fn new(program: &[BpfInsn]) -> Result<Self, Errno> {
        if program.is_empty() || program.len() > MAX_INSNS {
            return Err(Errno::Einval);
        }
        let mut insns = [BpfInsn::Ret(SeccompAction::Allow); MAX_INSNS];
        for (idx, insn) in program.iter().copied().enumerate() {
            if let Some(slot) = insns.get_mut(idx) {
                *slot = insn;
            } else {
                return Err(Errno::Einval);
            }
        }
        let filter = Self {
            insns,
            len: program.len(),
        };
        filter.verify_invariants()?;
        Ok(filter)
    }

    /// Returns the number of instructions in this filter.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the filter has zero instructions.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Evaluates the filter against `data` in strictly bounded forward steps.
    pub fn eval(&self, data: &SeccompData) -> Result<SeccompAction, Errno> {
        self.verify_invariants()?;
        let mut pc: usize = 0;
        let mut acc: u32 = 0;
        let mut steps: usize = 0;

        while steps < self.len {
            let insn = self.insns.get(pc).copied().ok_or(Errno::Einval)?;
            steps = steps.wrapping_add(1);
            match insn {
                BpfInsn::LoadAbs { offset } => {
                    acc = data.load_word(offset)?;
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::LoadImm { value } => {
                    acc = value;
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::AddImm { value } => {
                    acc = acc.wrapping_add(value);
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::SubImm { value } => {
                    acc = acc.wrapping_sub(value);
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::AndImm { value } => {
                    acc &= value;
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::OrImm { value } => {
                    acc |= value;
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::XorImm { value } => {
                    acc ^= value;
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::LshImm { shift } => {
                    acc = if shift >= 32 { 0 } else { acc << shift };
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::RshImm { shift } => {
                    acc = if shift >= 32 { 0 } else { acc >> shift };
                    pc = pc.checked_add(1).ok_or(Errno::Einval)?;
                }
                BpfInsn::JumpEq { imm, jt, jf } => {
                    let delta = if acc == imm { jt } else { jf };
                    pc = advance_jump(pc, delta, self.len)?;
                }
                BpfInsn::JumpGt { imm, jt, jf } => {
                    let delta = if acc > imm { jt } else { jf };
                    pc = advance_jump(pc, delta, self.len)?;
                }
                BpfInsn::JumpGe { imm, jt, jf } => {
                    let delta = if acc >= imm { jt } else { jf };
                    pc = advance_jump(pc, delta, self.len)?;
                }
                BpfInsn::JumpSet { imm, jt, jf } => {
                    let delta = if (acc & imm) != 0 { jt } else { jf };
                    pc = advance_jump(pc, delta, self.len)?;
                }
                BpfInsn::JumpAlways { offset } => {
                    pc = advance_jump(pc, offset, self.len)?;
                }
                BpfInsn::Ret(action) => return Ok(action),
            }
        }
        Err(Errno::Einval)
    }

    /// Re-validates all structural invariants of the compiled filter program.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len == 0 || self.len > MAX_INSNS {
            return Err(Errno::Einval);
        }
        let last_idx = self.len.checked_sub(1).ok_or(Errno::Einval)?;
        let last = self.insns.get(last_idx).copied().ok_or(Errno::Einval)?;
        if !matches!(last, BpfInsn::Ret(_)) {
            return Err(Errno::Einval);
        }

        for idx in 0..self.len {
            let insn = self.insns.get(idx).copied().ok_or(Errno::Einval)?;
            match insn {
                BpfInsn::LoadAbs { offset } => {
                    if (offset & 0x3) != 0 || offset >= SECCOMP_DATA_LEN {
                        return Err(Errno::Einval);
                    }
                }
                BpfInsn::JumpEq { jt, jf, .. }
                | BpfInsn::JumpGt { jt, jf, .. }
                | BpfInsn::JumpGe { jt, jf, .. }
                | BpfInsn::JumpSet { jt, jf, .. } => {
                    let _ = advance_jump(idx, jt, self.len)?;
                    let _ = advance_jump(idx, jf, self.len)?;
                }
                BpfInsn::JumpAlways { offset } => {
                    let _ = advance_jump(idx, offset, self.len)?;
                }
                BpfInsn::LoadImm { .. }
                | BpfInsn::AddImm { .. }
                | BpfInsn::SubImm { .. }
                | BpfInsn::AndImm { .. }
                | BpfInsn::OrImm { .. }
                | BpfInsn::XorImm { .. }
                | BpfInsn::LshImm { .. }
                | BpfInsn::RshImm { .. }
                | BpfInsn::Ret(_) => {}
            }
        }
        Ok(())
    }

    /// Feeds the filter length and active instruction sequence into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        for idx in 0..self.len {
            if let Some(insn) = self.insns.get(idx) {
                insn.hash_state(hasher);
            }
        }
    }
}

fn advance_jump(pc: usize, offset: u8, len: usize) -> Result<usize, Errno> {
    let target = pc
        .checked_add(1)
        .and_then(|next| next.checked_add(usize::from(offset)))
        .ok_or(Errno::Einval)?;
    if target >= len {
        return Err(Errno::Einval);
    }
    Ok(target)
}

/// Per-process seccomp state holding `no_new_privs` and a bounded stack of filters.
///
/// When evaluating, every installed filter runs and the highest-severity [`SeccompAction`]
/// wins (`Kill > Errno > Trace > Allow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompState<
    const MAX_FILTERS: usize = DEFAULT_SECCOMP_MAX_FILTERS,
    const MAX_INSNS: usize = DEFAULT_SECCOMP_MAX_INSNS,
> {
    no_new_privs: bool,
    filters: [SeccompFilter<MAX_INSNS>; MAX_FILTERS],
    count: usize,
}

impl<const MAX_FILTERS: usize, const MAX_INSNS: usize> Default
    for SeccompState<MAX_FILTERS, MAX_INSNS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FILTERS: usize, const MAX_INSNS: usize> SeccompState<MAX_FILTERS, MAX_INSNS> {
    /// Creates an empty [`SeccompState`] with `no_new_privs = false`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            no_new_privs: false,
            filters: [SeccompFilter::allow_all(); MAX_FILTERS],
            count: 0,
        }
    }

    /// Returns whether `PR_SET_NO_NEW_PRIVS` is enabled.
    #[must_use]
    pub const fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }

    /// Irreversibly enables `no_new_privs`.
    pub const fn set_no_new_privs(&mut self) {
        self.no_new_privs = true;
    }

    /// Returns the number of installed filters.
    #[must_use]
    pub const fn filter_count(&self) -> usize {
        self.count
    }

    /// Installs a validated filter onto the stack.
    ///
    /// Requires `no_new_privs` to be enabled unless the caller explicitly holds `CAP_SYS_ADMIN`
    /// (`allow_without_nnp`).
    pub fn push_filter(
        &mut self,
        filter: SeccompFilter<MAX_INSNS>,
        allow_without_nnp: bool,
    ) -> Result<(), Errno> {
        if !self.no_new_privs && !allow_without_nnp {
            return Err(Errno::Eacces);
        }
        filter.verify_invariants()?;
        let slot = self.filters.get_mut(self.count).ok_or(Errno::Enospc)?;
        *slot = filter;
        self.count = self.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(())
    }

    /// Evaluates all installed filters against `data`, returning the highest-severity action.
    ///
    /// Matches Linux `kernel/seccomp.c`: traverses newest to oldest so the newest
    /// filter wins on equal severity.
    pub fn eval(&self, data: &SeccompData) -> Result<SeccompAction, Errno> {
        if self.count > MAX_FILTERS {
            return Err(Errno::Einval);
        }
        let mut combined = SeccompAction::Allow;
        let mut idx = self.count;
        while idx > 0 {
            idx = idx.saturating_sub(1);
            let filter = self.filters.get(idx).ok_or(Errno::Einval)?;
            let action = filter.eval(data)?;
            combined = combined.combine(action);
        }
        Ok(combined)
    }

    /// Verifies that the filter count is in bounds and every active filter is valid.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.count > MAX_FILTERS {
            return Err(Errno::Einval);
        }
        for idx in 0..self.count {
            let filter = self.filters.get(idx).ok_or(Errno::Einval)?;
            filter.verify_invariants()?;
        }
        Ok(())
    }

    /// Feeds `no_new_privs`, filter count, and each active filter into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.no_new_privs));
        hasher.write_u64(self.count as u64);
        for idx in 0..self.count {
            if let Some(filter) = self.filters.get(idx) {
                filter.hash_state(hasher);
            }
        }
    }
}

/// Minimal Linux Security Module (LSM) hook invocation descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum LsmHook {
    TaskAlloc {
        pid: Pid,
    },
    TaskExec {
        pid: Pid,
        uid: Uid,
        no_new_privs: bool,
    },
    FileOpen {
        pid: Pid,
        inode: u64,
        write: bool,
        exec: bool,
    },
    SocketCreate {
        pid: Pid,
        family: u32,
        sock_type: u32,
    },
    CapCheck {
        pid: Pid,
        cap: Cap,
    },
    Syscall {
        pid: Pid,
        nr: u32,
    },
    PtraceAccess {
        tracer: Pid,
        target: Pid,
    },
    BpfLoad {
        pid: Pid,
    },
}

/// Authorization decision returned by an [`LsmPolicy`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum LsmDecision {
    Allow,
    Deny(Errno),
}

impl LsmDecision {
    /// Returns `true` when the hook is permitted.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Converts the decision to `Result<(), Errno>`.
    pub const fn into_result(self) -> Result<(), Errno> {
        match self {
            Self::Allow => Ok(()),
            Self::Deny(err) => Err(err),
        }
    }
}

/// Pluggable mandatory access control policy evaluated at kernel security hooks.
pub trait LsmPolicy {
    /// Returns the human-readable policy identifier.
    fn name(&self) -> &'static str;

    /// Evaluates `hook` and returns [`LsmDecision::Allow`] or [`LsmDecision::Deny`].
    fn check(&self, hook: LsmHook) -> LsmDecision;

    /// Verifies internal policy invariants.
    fn verify_invariants(&self) -> Result<(), Errno> {
        Ok(())
    }

    /// Feeds the policy's deterministic state into `hasher`.
    fn hash_state(&self, hasher: &mut DeterministicHasher);
}

/// Permissive LSM policy that allows every hook.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct DefaultAllowPolicy;

impl LsmPolicy for DefaultAllowPolicy {
    fn name(&self) -> &'static str {
        "default-allow"
    }

    fn check(&self, _hook: LsmHook) -> LsmDecision {
        LsmDecision::Allow
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(self.name().as_bytes());
    }
}

/// Restrictive LSM policy that blocks ptrace, BPF loading, W+X opens, and high-risk caps.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct StrictPolicy;

impl LsmPolicy for StrictPolicy {
    fn name(&self) -> &'static str {
        "strict"
    }

    fn check(&self, hook: LsmHook) -> LsmDecision {
        match hook {
            LsmHook::PtraceAccess { .. } | LsmHook::BpfLoad { .. } => {
                LsmDecision::Deny(Errno::Eperm)
            }
            LsmHook::FileOpen {
                write: true,
                exec: true,
                ..
            } => LsmDecision::Deny(Errno::Eacces),
            LsmHook::CapCheck { cap, .. } if cap.is_strict_restricted() => {
                LsmDecision::Deny(Errno::Eperm)
            }
            LsmHook::TaskAlloc { .. }
            | LsmHook::TaskExec { .. }
            | LsmHook::FileOpen { .. }
            | LsmHook::SocketCreate { .. }
            | LsmHook::CapCheck { .. }
            | LsmHook::Syscall { .. } => LsmDecision::Allow,
        }
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(self.name().as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_set_basic_operations_and_bounds() {
        let mut set = CapSet::empty();
        assert!(set.is_empty());
        assert_eq!(set.count(), 0);
        set.insert(Cap::CapNetBindService);
        set.insert(Cap::CapKill);
        assert!(set.contains(Cap::CapNetBindService));
        assert!(set.contains(Cap::CapKill));
        assert_eq!(set.count(), 2);
        set.remove(Cap::CapKill);
        assert!(!set.contains(Cap::CapKill));
        assert_eq!(CapSet::from_raw(1u64 << 41), Err(Errno::Einval));
        assert_eq!(Cap::from_raw(41), Err(Errno::Einval));
    }

    #[test]
    fn process_caps_enforce_effective_subset_of_permitted() {
        let mut caps = ProcessCaps::unprivileged();
        assert_eq!(caps.verify_invariants(), Ok(()));
        assert_eq!(caps.raise_effective(Cap::CapSysAdmin), Err(Errno::Eperm));

        let mut p = CapSet::empty();
        p.insert(Cap::CapNetBindService);
        let mut e = CapSet::empty();
        e.insert(Cap::CapNetAdmin);
        assert_eq!(
            ProcessCaps::new(e, p, CapSet::empty(), CapSet::all()),
            Err(Errno::Eperm)
        );
    }

    #[test]
    fn seccomp_filter_rejects_out_of_bounds_and_unterminated_programs() {
        assert_eq!(SeccompFilter::<8>::new(&[]), Err(Errno::Einval));
        assert_eq!(
            SeccompFilter::<8>::new(&[BpfInsn::LoadImm { value: 1 }]),
            Err(Errno::Einval)
        );
        assert_eq!(
            SeccompFilter::<8>::new(&[
                BpfInsn::LoadAbs { offset: 2 },
                BpfInsn::Ret(SeccompAction::Allow),
            ]),
            Err(Errno::Einval)
        );
        assert_eq!(
            SeccompFilter::<8>::new(&[
                BpfInsn::JumpAlways { offset: 1 },
                BpfInsn::Ret(SeccompAction::Allow),
            ]),
            Err(Errno::Einval)
        );
    }

    #[test]
    fn lsm_policies_check_hooks_consistently() {
        let allow = DefaultAllowPolicy;
        let strict = StrictPolicy;

        let ptrace = LsmHook::PtraceAccess {
            tracer: Pid(10),
            target: Pid(20),
        };
        assert_eq!(allow.check(ptrace), LsmDecision::Allow);
        assert_eq!(strict.check(ptrace), LsmDecision::Deny(Errno::Eperm));
    }
}
