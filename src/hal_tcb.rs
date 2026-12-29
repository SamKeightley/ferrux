// SPDX-License-Identifier: GPL-2.0-only
//! Safe Framekernel Hardware Substrate boundary (`rlinux-hal-tcb` contract).
//!
//! Unavoidable Ring-0 CPU/MMU/IOMMU register operations sit behind
//! [`HardwareSubstrate`]. Ring-A kernel policy crates only touch [`UserContext`]
//! and emit declarative [`HardwareEffect`] values.

use crate::errno::Errno;
use crate::uapi::HardwareEffect;

/// Sanitized user-mode CPU register context (privileged flags such as `IF`/`IOPL` omitted).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserContext {
    pub rip: u64,
    pub rsp: u64,
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
}

/// Safe trait contract implemented by platform boot layers (`x86_64`, `riscv64gc`)
/// or deterministic simulation harnesses.
pub trait HardwareSubstrate {
    /// Apply a declarative [`HardwareEffect`] emitted by the deterministic kernel core.
    fn apply_effect(&mut self, effect: &HardwareEffect) -> Result<(), Errno>;
}
