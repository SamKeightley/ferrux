//! Deterministic hypervisor detection, paravirtual framing, and PV clock helpers.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - [`HvVendor`]: identification from 12-byte CPUID-like hypervisor signatures
//!   (`None`, `Kvm`, `Xen`, `HyperV`, `Qemu`, `Unknown`).
//! - [`PvFeatures`]: validated paravirtual feature flag bitset.
//! - [`HypercallRequest`], [`HypercallStatus`], and [`HypercallResponse`]: fixed
//!   little-endian wire framing with explicit validation.
//! - [`PvClock`]: checked `u128` TSC-delta scaling helper without overflow.
//! - [`HvState`]: canonical state bundle with [`DeterministicHasher`] support.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Fixed length of a CPUID-like hypervisor vendor signature string.
pub const HV_SIGNATURE_LEN: usize = 12;

/// Serialized size of [`HypercallRequest`] in bytes (`opcode` + 4 `u64` args).
pub const HYPERCALL_REQ_SIZE: usize = 40;

/// Serialized size of [`HypercallResponse`] in bytes (`status: i64` + `value: u64`).
pub const HYPERCALL_RESP_SIZE: usize = 16;

const SIG_NONE: [u8; HV_SIGNATURE_LEN] = [0u8; HV_SIGNATURE_LEN];
/// Canonical 12-byte hypervisor signature for KVM.
pub const SIG_KVM: [u8; HV_SIGNATURE_LEN] = *b"KVMKVMKVM\0\0\0";
/// Canonical 12-byte hypervisor signature for Xen.
pub const SIG_XEN: [u8; HV_SIGNATURE_LEN] = *b"XenVMMXenVMM";
/// Canonical 12-byte hypervisor signature for Microsoft Hyper-V.
pub const SIG_HYPERV: [u8; HV_SIGNATURE_LEN] = *b"Microsoft Hv";
/// Canonical 12-byte hypervisor signature for QEMU TCG.
pub const SIG_QEMU: [u8; HV_SIGNATURE_LEN] = *b"TCGTCGTCGTCG";

/// Paravirt feature bit: paravirtualized clock source.
pub const PV_FEATURE_CLOCK: u64 = 1 << 0;
/// Paravirt feature bit: paravirtualized EOI.
pub const PV_FEATURE_EOI: u64 = 1 << 1;
/// Paravirt feature bit: steal-time accounting.
pub const PV_FEATURE_STEAL_TIME: u64 = 1 << 2;
/// Paravirt feature bit: asynchronous page faults.
pub const PV_FEATURE_ASYNC_PF: u64 = 1 << 3;
/// Paravirt feature bit: paravirtualized IPI.
pub const PV_FEATURE_IPI: u64 = 1 << 4;
/// Paravirt feature bit: paravirtualized TLB shootdown.
pub const PV_FEATURE_TLB_FLUSH: u64 = 1 << 5;
/// Paravirt feature bit: paravirtualized spinlock yield.
pub const PV_FEATURE_SPINLOCK: u64 = 1 << 6;

const PV_FEATURE_VALID_MASK: u64 = PV_FEATURE_CLOCK
    | PV_FEATURE_EOI
    | PV_FEATURE_STEAL_TIME
    | PV_FEATURE_ASYNC_PF
    | PV_FEATURE_IPI
    | PV_FEATURE_TLB_FLUSH
    | PV_FEATURE_SPINLOCK;

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

fn read_i64_le(buf: &[u8], offset: usize) -> Result<i64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(i64::from_le_bytes(arr))
}

fn write_bytes_at(out: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(bytes.len()).ok_or(Errno::Einval)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(bytes);
    Ok(())
}

/// Identified hypervisor vendor from a 12-byte CPUID-like signature.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HvVendor {
    None = 0,
    Kvm = 1,
    Xen = 2,
    HyperV = 3,
    Qemu = 4,
    Unknown = 5,
}

impl HvVendor {
    /// Identifies the hypervisor vendor from a 12-byte signature.
    #[must_use]
    pub const fn from_signature(sig: &[u8; HV_SIGNATURE_LEN]) -> Self {
        match *sig {
            SIG_NONE => Self::None,
            SIG_KVM => Self::Kvm,
            SIG_XEN => Self::Xen,
            SIG_HYPERV => Self::HyperV,
            SIG_QEMU => Self::Qemu,
            _ => Self::Unknown,
        }
    }

    /// Returns a canonical static vendor label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Kvm => "kvm",
            Self::Xen => "xen",
            Self::HyperV => "hyperv",
            Self::Qemu => "qemu",
            Self::Unknown => "unknown",
        }
    }
}

/// Validated paravirtualization feature bitset.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, Hash)]
pub struct PvFeatures(u64);

impl PvFeatures {
    pub const EMPTY: Self = Self(0);

    /// Decodes a raw feature bitmask, rejecting unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u64) -> Result<Self, Errno> {
        if (raw & !PV_FEATURE_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, flag: u64) -> bool {
        (self.0 & flag) == flag
    }

    /// Adds known feature bit(s), rejecting unknown bits with [`Errno::Einval`].
    pub const fn insert(&mut self, flag: u64) -> Result<(), Errno> {
        if (flag & !PV_FEATURE_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        self.0 |= flag;
        Ok(())
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Hypercall request frame containing an opcode and 4 register-sized arguments.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HypercallRequest {
    pub opcode: u64,
    pub args: [u64; 4],
}

impl HypercallRequest {
    #[must_use]
    pub const fn new(opcode: u64, args: [u64; 4]) -> Self {
        Self { opcode, args }
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; HYPERCALL_REQ_SIZE] {
        let mut buf = [0u8; HYPERCALL_REQ_SIZE];
        let _ = self.encode_le(&mut buf);
        buf
    }

    /// Encodes the request in little-endian layout into the first 40 bytes of `out`.
    pub fn encode_le(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < HYPERCALL_REQ_SIZE {
            return Err(Errno::Einval);
        }
        write_bytes_at(out, 0, &self.opcode.to_le_bytes())?;
        write_bytes_at(out, 8, &self.args[0].to_le_bytes())?;
        write_bytes_at(out, 16, &self.args[1].to_le_bytes())?;
        write_bytes_at(out, 24, &self.args[2].to_le_bytes())?;
        write_bytes_at(out, 32, &self.args[3].to_le_bytes())?;
        Ok(HYPERCALL_REQ_SIZE)
    }

    /// Decodes a little-endian hypercall request from `src`.
    pub fn decode_le(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < HYPERCALL_REQ_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            opcode: read_u64_le(src, 0)?,
            args: [
                read_u64_le(src, 8)?,
                read_u64_le(src, 16)?,
                read_u64_le(src, 24)?,
                read_u64_le(src, 32)?,
            ],
        })
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

/// Checked status code returned in a [`HypercallResponse`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum HypercallStatus {
    Ok = 0,
    Perm = -1,
    Again = -11,
    Fault = -14,
    Busy = -16,
    Inval = -22,
    Nosys = -38,
}

impl HypercallStatus {
    /// Decodes a raw signed hypercall status code, rejecting unknown values with [`Errno::Einval`].
    pub const fn from_raw(raw: i64) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Ok),
            -1 => Ok(Self::Perm),
            -11 => Ok(Self::Again),
            -14 => Ok(Self::Fault),
            -16 => Ok(Self::Busy),
            -22 => Ok(Self::Inval),
            -38 => Ok(Self::Nosys),
            _ => Err(Errno::Einval),
        }
    }

    #[must_use]
    pub const fn to_raw(self) -> i64 {
        self as i64
    }
}

/// Hypercall response frame containing a checked status code and return value.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HypercallResponse {
    pub status: HypercallStatus,
    pub value: u64,
}

impl HypercallResponse {
    #[must_use]
    pub const fn ok(value: u64) -> Self {
        Self {
            status: HypercallStatus::Ok,
            value,
        }
    }

    #[must_use]
    pub const fn err(status: HypercallStatus) -> Self {
        Self { status, value: 0 }
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; HYPERCALL_RESP_SIZE] {
        let mut buf = [0u8; HYPERCALL_RESP_SIZE];
        let _ = self.encode_le(&mut buf);
        buf
    }

    /// Encodes the response in little-endian layout into the first 16 bytes of `out`.
    pub fn encode_le(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < HYPERCALL_RESP_SIZE {
            return Err(Errno::Einval);
        }
        write_bytes_at(out, 0, &self.status.to_raw().to_le_bytes())?;
        write_bytes_at(out, 8, &self.value.to_le_bytes())?;
        Ok(HYPERCALL_RESP_SIZE)
    }

    /// Decodes and validates a little-endian hypercall response from `src`.
    pub fn decode_le(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < HYPERCALL_RESP_SIZE {
            return Err(Errno::Einval);
        }
        let status_raw = read_i64_le(src, 0)?;
        let status = HypercallStatus::from_raw(status_raw)?;
        let value = read_u64_le(src, 8)?;
        Ok(Self { status, value })
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

/// Deterministic paravirtualized clock scaling parameters (`base_tsc`, `base_system_ns`, `mul_frac`, `shift`).
///
/// Computes `base_system_ns + ((delta_tsc << shift) * mul_frac) >> 32` using checked `u128`
/// arithmetic so overflows and backward TSC deltas fail explicitly.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct PvClock {
    pub base_tsc: u64,
    pub base_system_ns: u64,
    pub mul_frac: u32,
    pub shift: i8,
}

impl PvClock {
    /// Creates a new [`PvClock`], validating `shift` is within `-31..=31`.
    pub const fn new(
        base_tsc: u64,
        base_system_ns: u64,
        mul_frac: u32,
        shift: i8,
    ) -> Result<Self, Errno> {
        if shift < -31 || shift > 31 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            base_tsc,
            base_system_ns,
            mul_frac,
            shift,
        })
    }

    /// Scales `current_tsc - base_tsc` into nanoseconds using checked `u128` arithmetic.
    ///
    /// - Returns [`Errno::Einval`] if `current_tsc < base_tsc` or `shift` is out of range.
    /// - Returns [`Errno::Eoverflow`] on shift, multiply, or `u64` narrowing overflow.
    pub fn scale_delta_ns(&self, current_tsc: u64) -> Result<u64, Errno> {
        if self.shift < -31 || self.shift > 31 {
            return Err(Errno::Einval);
        }
        let delta = current_tsc
            .checked_sub(self.base_tsc)
            .ok_or(Errno::Einval)?;
        let shifted = if self.shift >= 0 {
            u128::from(delta)
                .checked_shl(self.shift as u32)
                .ok_or(Errno::Eoverflow)?
        } else {
            u128::from(delta) >> u32::from(self.shift.unsigned_abs())
        };
        let product = shifted
            .checked_mul(u128::from(self.mul_frac))
            .ok_or(Errno::Eoverflow)?;
        let scaled = product >> 32;
        u64::try_from(scaled).map_err(|_| Errno::Eoverflow)
    }

    /// Computes the absolute deterministic paravirt timestamp at `current_tsc`.
    pub fn now_ns(&self, current_tsc: u64) -> Result<LogicalTick, Errno> {
        let delta_ns = self.scale_delta_ns(current_tsc)?;
        self.base_system_ns
            .checked_add(delta_ns)
            .map(LogicalTick)
            .ok_or(Errno::Eoverflow)
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.base_tsc);
        hasher.write_u64(self.base_system_ns);
        hasher.write_u32(self.mul_frac);
        hasher.write_bytes(&[self.shift as u8]);
    }
}

/// Complete deterministic hypervisor interface state.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HvState {
    vendor: HvVendor,
    features: PvFeatures,
    clock: PvClock,
    hypercall_count: u64,
}

impl HvState {
    /// Initializes hypervisor state from a 12-byte vendor signature, features, and PV clock.
    #[must_use]
    pub const fn detect(
        signature: &[u8; HV_SIGNATURE_LEN],
        features: PvFeatures,
        clock: PvClock,
    ) -> Self {
        Self {
            vendor: HvVendor::from_signature(signature),
            features,
            clock,
            hypercall_count: 0,
        }
    }

    #[must_use]
    pub const fn vendor(&self) -> HvVendor {
        self.vendor
    }

    #[must_use]
    pub const fn features(&self) -> PvFeatures {
        self.features
    }

    #[must_use]
    pub const fn clock(&self) -> PvClock {
        self.clock
    }

    #[must_use]
    pub const fn hypercall_count(&self) -> u64 {
        self.hypercall_count
    }

    /// Increments the deterministic hypercall counter.
    pub fn record_hypercall(&mut self) {
        self.hypercall_count = self.hypercall_count.saturating_add(1);
    }

    /// Feeds the complete canonical state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.vendor as u8));
        hasher.write_u64(self.features.bits());
        self.clock.hash_state(hasher);
        hasher.write_u64(self.hypercall_count);
    }

    /// Returns a deterministic 64-bit digest of the complete canonical state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
