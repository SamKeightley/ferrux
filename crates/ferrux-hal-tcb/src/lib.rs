#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::HardwareEffect;
use ferrux_types::Errno;

/// Sanitized user-mode CPU register context (Invariant 2: privileged flags like `IF`/`IOPL` omitted).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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

/// Safe Framekernel Hardware Substrate boundary.
///
/// In bare-metal Ring-0 builds (Phase 2), the platform implementation (`x86_64` / `riscv64gc`)
/// implements this trait inside a dedicated, Verus-verified TCB crate upholding the 7 Framekernel
/// Soundness Invariants while keeping 100% of `ferrux-*` kernel crates `#![forbid(unsafe_code)]`.
pub trait HardwareSubstrate {
    /// Applies a declarative `HardwareEffect` emitted by the deterministic Ring-A kernel core.
    fn apply_effect(&mut self, effect: &HardwareEffect) -> Result<(), Errno>;
}
