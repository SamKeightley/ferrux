// SPDX-License-Identifier: GPL-2.0
//! Locked reference counts matching Linux `lib/lockref.c`.
//!
//! The count is paired with a spinlock. This port is single-threaded, so the
//! lock is a held flag and the Linux `cmpxchg` loops become ordinary updates.

use crate::errno::Errno;

/// Linux `__LOCKREF_DEAD_VAL`.
pub const LOCKREF_DEAD: i32 = -128;

/// Linux `struct lockref`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lockref {
    count: i32,
    locked: bool,
}

impl Lockref {
    /// Linux `lockref_init`. The initial count is 1.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: 1,
            locked: false,
        }
    }

    /// Current reference count, including the dead sentinel.
    #[must_use]
    pub fn count(&self) -> i32 {
        self.count
    }

    /// Whether this port currently holds the lockref spinlock.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Take the lockref spinlock. Linux callers do this with `spin_lock`.
    pub fn lock(&mut self) {
        self.locked = true;
    }

    /// Release the lockref spinlock.
    pub fn unlock(&mut self) {
        self.locked = false;
    }

    /// Linux `lockref_is_dead`. Reliable while the lock is held.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.count == LOCKREF_DEAD
    }

    /// Linux `lockref_is_dead_or_zero`.
    #[must_use]
    pub fn is_dead_or_zero(&self) -> bool {
        self.count == LOCKREF_DEAD || self.count == 0
    }
}

impl Default for Lockref {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux `lockref_get`.
pub fn lockref_get(lockref: &mut Lockref) {
    lockref.count = lockref.count.wrapping_add(1);
}

/// Linux `lockref_get_not_zero`. Fails when the count is 0 or dead.
#[must_use]
pub fn lockref_get_not_zero(lockref: &mut Lockref) -> bool {
    if lockref.count > 0 {
        lockref.count = lockref.count.wrapping_add(1);
        true
    } else {
        false
    }
}

/// Linux `lockref_put_return`.
///
/// Decrements and returns the new count. Returns `-1` when the lockref is
/// dead, already zero or negative, or the spinlock is held.
pub fn lockref_put_return(lockref: &mut Lockref) -> i32 {
    if lockref.locked || lockref.count <= 0 {
        return -1;
    }
    lockref.count -= 1;
    lockref.count
}

/// Linux `lockref_put_or_lock`.
///
/// Decrements and returns true when the count was greater than 1. Otherwise
/// takes the spinlock and returns false so the caller can finish under the lock.
#[must_use]
pub fn lockref_put_or_lock(lockref: &mut Lockref) -> bool {
    if lockref.count <= 1 {
        lockref.locked = true;
        false
    } else {
        lockref.count -= 1;
        true
    }
}

/// Linux `lockref_mark_dead`. The caller must hold the spinlock.
pub fn lockref_mark_dead(lockref: &mut Lockref) -> Result<(), Errno> {
    if !lockref.locked {
        return Err(Errno::Inval);
    }
    lockref.count = LOCKREF_DEAD;
    Ok(())
}

/// Linux `lockref_get_not_dead`. Succeeds when the count is zero or positive.
#[must_use]
pub fn lockref_get_not_dead(lockref: &mut Lockref) -> bool {
    if lockref.count >= 0 {
        lockref.count = lockref.count.wrapping_add(1);
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_get_and_put_return() {
        let mut lockref = Lockref::new();
        assert_eq!(lockref.count(), 1);
        assert!(!lockref.is_dead());
        lockref_get(&mut lockref);
        assert_eq!(lockref.count(), 2);
        assert_eq!(lockref_put_return(&mut lockref), 1);
        assert_eq!(lockref_put_return(&mut lockref), 0);
        assert!(lockref.is_dead_or_zero());
        assert_eq!(lockref_put_return(&mut lockref), -1);
        assert_eq!(lockref.count(), 0);
    }

    #[test]
    fn get_not_zero_rejects_zero_and_dead() {
        let mut lockref = Lockref::new();
        assert!(lockref_get_not_zero(&mut lockref));
        assert_eq!(lockref.count(), 2);
        assert_eq!(lockref_put_return(&mut lockref), 1);
        assert_eq!(lockref_put_return(&mut lockref), 0);
        assert!(!lockref_get_not_zero(&mut lockref));
        lockref.lock();
        assert_eq!(lockref_mark_dead(&mut lockref), Ok(()));
        lockref.unlock();
        assert!(!lockref_get_not_zero(&mut lockref));
        assert!(lockref.is_dead());
    }

    #[test]
    fn put_or_lock_takes_lock_on_last_ref() {
        let mut lockref = Lockref::new();
        lockref_get(&mut lockref);
        assert!(lockref_put_or_lock(&mut lockref));
        assert!(!lockref.is_locked());
        assert_eq!(lockref.count(), 1);
        assert!(!lockref_put_or_lock(&mut lockref));
        assert!(lockref.is_locked());
        assert_eq!(lockref.count(), 1);
        assert_eq!(lockref_put_return(&mut lockref), -1);
        lockref.unlock();
        assert_eq!(lockref_put_return(&mut lockref), 0);
    }

    #[test]
    fn mark_dead_requires_lock_and_blocks_get_not_dead() {
        let mut lockref = Lockref::new();
        assert_eq!(lockref_mark_dead(&mut lockref), Err(Errno::Inval));
        assert_eq!(lockref_put_return(&mut lockref), 0);
        assert!(lockref_get_not_dead(&mut lockref));
        assert_eq!(lockref.count(), 1);
        lockref.lock();
        assert_eq!(lockref_mark_dead(&mut lockref), Ok(()));
        lockref.unlock();
        assert!(!lockref_get_not_dead(&mut lockref));
        assert!(!lockref_get_not_zero(&mut lockref));
        assert_eq!(lockref_put_return(&mut lockref), -1);
    }

    #[test]
    fn get_helpers_wrap_without_panic_at_i32_max() {
        let mut lr = Lockref {
            count: i32::MAX,
            locked: false,
        };
        assert!(lockref_get_not_zero(&mut lr));
        assert_eq!(lr.count(), i32::MIN);

        let mut lr2 = Lockref {
            count: i32::MAX,
            locked: false,
        };
        assert!(lockref_get_not_dead(&mut lr2));
        assert_eq!(lr2.count(), i32::MIN);
    }
}
