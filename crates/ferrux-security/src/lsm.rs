// SPDX-License-Identifier: GPL-2.0-only
//! Minimal Linux Security Module (LSM) hook policy engine for Ferrux.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap definitions for
//! mandatory access control hooks ([`LsmHook`]), policy decisions ([`LsmDecision`]),
//! and pluggable policy implementations ([`LsmPolicy`], [`DefaultAllowPolicy`],
//! [`StrictPolicy`]).

use crate::cred::{CAP_LAST_CAP, CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE, CAP_SYS_RAWIO};
use ferrux_types::{DeterministicHasher, Errno, Pid, Uid};

/// Linux `CAP_SYS_BOOT` capability index (`include/uapi/linux/capability.h`).
pub const CAP_SYS_BOOT: u32 = 22;
/// Linux `CAP_MAC_OVERRIDE` capability index (`include/uapi/linux/capability.h`).
pub const CAP_MAC_OVERRIDE: u32 = 32;
/// Linux `CAP_MAC_ADMIN` capability index (`include/uapi/linux/capability.h`).
pub const CAP_MAC_ADMIN: u32 = 33;
/// Linux `CAP_BPF` capability index (`include/uapi/linux/capability.h`).
pub const CAP_BPF: u32 = 39;

/// Returns whether capability index `cap` is restricted under [`StrictPolicy`].
#[must_use]
pub const fn is_strict_restricted_cap(cap: u32) -> bool {
    matches!(
        cap,
        CAP_SYS_MODULE
            | CAP_SYS_RAWIO
            | CAP_SYS_PTRACE
            | CAP_SYS_ADMIN
            | CAP_SYS_BOOT
            | CAP_MAC_OVERRIDE
            | CAP_MAC_ADMIN
            | CAP_BPF
    )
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
        cap: u32,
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
            LsmHook::CapCheck { cap, .. } if cap > CAP_LAST_CAP => LsmDecision::Deny(Errno::Einval),
            LsmHook::CapCheck { cap, .. } if is_strict_restricted_cap(cap) => {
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
