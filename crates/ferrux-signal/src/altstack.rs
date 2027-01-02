//! Linux `sigaltstack(2)` alternate signal stack state and invariants (`kernel/signal.c`).

use ferrux_types::{DeterministicHasher, Errno, VirtAddr};

/// `ss_flags`: process is currently executing on the alternate signal stack.
pub const SS_ONSTACK: u32 = 1;

/// `ss_flags`: alternate signal stack is disabled.
pub const SS_DISABLE: u32 = 2;

/// Minimum size (in bytes) required for an enabled alternate signal stack.
pub const MINSIGSTKSZ: usize = 2048;

/// Default recommended size (in bytes) for an alternate signal stack.
pub const SIGSTKSZ: usize = 8192;

/// Mask of all supported `ss_flags` bits.
const VALID_SS_FLAGS: u32 = SS_ONSTACK | SS_DISABLE;

/// Per-process alternate signal stack (`stack_t`) matching Linux `kernel/signal.c` semantics.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SigAltStack {
    /// Base (lowest) address of the alternate signal stack.
    pub sp: VirtAddr,
    /// Size of the alternate signal stack in bytes.
    pub size: usize,
    /// Flags (`0`, `SS_ONSTACK`, or `SS_DISABLE`).
    pub flags: u32,
    /// Whether a signal handler is currently executing on this alternate stack.
    pub active: bool,
}

impl Default for SigAltStack {
    fn default() -> Self {
        Self::disabled()
    }
}

impl SigAltStack {
    /// Returns a disabled alternate signal stack.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            sp: VirtAddr(0),
            size: 0,
            flags: SS_DISABLE,
            active: false,
        }
    }

    /// Constructs a validated alternate signal stack.
    ///
    /// - Unknown bits in `flags` return `Errno::Einval`.
    /// - `SS_DISABLE` normalizes the stack to disabled (`sp = 0`, `size = 0`).
    /// - Enabled stacks require a non-null base address (`Errno::Einval`) and
    ///   `size >= MINSIGSTKSZ` (`Errno::Enomem`), and must not overflow `u64`.
    pub fn new(sp: VirtAddr, size: usize, flags: u32) -> Result<Self, Errno> {
        if (flags & !VALID_SS_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if (flags & SS_DISABLE) != 0 {
            return Ok(Self::disabled());
        }
        if sp.0 == 0 {
            return Err(Errno::Einval);
        }
        if size < MINSIGSTKSZ {
            return Err(Errno::Enomem);
        }
        let size_u64 = u64::try_from(size).map_err(|_| Errno::Einval)?;
        let _ = sp.0.checked_add(size_u64).ok_or(Errno::Einval)?;
        Ok(Self {
            sp,
            size,
            flags: 0,
            active: false,
        })
    }

    /// Returns `true` if the alternate signal stack is disabled.
    #[must_use]
    pub const fn is_disabled(self) -> bool {
        (self.flags & SS_DISABLE) != 0
    }

    /// Returns `true` if the alternate signal stack is enabled and usable.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !self.is_disabled() && self.sp.0 != 0 && self.size >= MINSIGSTKSZ
    }

    /// Returns the exclusive top (highest) address of the stack region for descending stacks.
    #[must_use]
    pub fn top(self) -> Option<VirtAddr> {
        if !self.is_enabled() {
            return None;
        }
        let size_u64 = u64::try_from(self.size).ok()?;
        Some(VirtAddr(self.sp.0.checked_add(size_u64)?))
    }

    /// Returns `true` if `current_sp` lies within `[sp, sp + size)`.
    #[must_use]
    pub fn contains_sp(self, current_sp: VirtAddr) -> bool {
        let Some(top) = self.top() else {
            return false;
        };
        current_sp.0 >= self.sp.0 && current_sp.0 < top.0
    }

    /// Returns the effective `ss_flags` reported to userspace for `current_sp`.
    #[must_use]
    pub fn effective_flags(self, current_sp: VirtAddr) -> u32 {
        if self.is_disabled() {
            SS_DISABLE
        } else if self.active || self.contains_sp(current_sp) {
            SS_ONSTACK
        } else {
            0
        }
    }

    /// Returns a snapshot of this stack with `flags` reflecting `effective_flags(current_sp)`.
    #[must_use]
    pub fn snapshot(self, current_sp: VirtAddr) -> Self {
        Self {
            sp: self.sp,
            size: self.size,
            flags: self.effective_flags(current_sp),
            active: self.active,
        }
    }

    /// Verifies structural invariants for this alternate stack.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.flags & !VALID_SS_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if self.is_disabled() {
            if self.sp.0 != 0 || self.size != 0 || self.active {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if self.sp.0 == 0 || self.size < MINSIGSTKSZ {
            return Err(Errno::Einval);
        }
        let size_u64 = u64::try_from(self.size).map_err(|_| Errno::Einval)?;
        let _ = self.sp.0.checked_add(size_u64).ok_or(Errno::Einval)?;
        Ok(())
    }

    /// Feeds the stack state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.sp.0);
        hasher.write_u64(u64::try_from(self.size).unwrap_or(0));
        hasher.write_u32(self.flags);
        hasher.write_u32(u32::from(self.active));
    }
}
