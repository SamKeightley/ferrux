// SPDX-License-Identifier: GPL-2.0-only
//! RCU-safe reference counts matching Linux `lib/rcuref.c`.
//!
//! The stored counter is one less than the held reference count.
//! Saturation and the dead zone keep a bad count from wrapping. This port
//! is single-threaded, so the Linux atomics are ordinary updates.

/// Linux `RCUREF_ONEREF`.
pub const RCUREF_ONEREF: u32 = 0x0000_0000;
/// Linux `RCUREF_MAXREF`.
pub const RCUREF_MAXREF: u32 = 0x7fff_ffff;
/// Linux `RCUREF_SATURATED`.
pub const RCUREF_SATURATED: u32 = 0xa000_0000;
/// Linux `RCUREF_RELEASED`.
pub const RCUREF_RELEASED: u32 = 0xc000_0000;
/// Linux `RCUREF_DEAD`.
pub const RCUREF_DEAD: u32 = 0xe000_0000;
/// Linux `RCUREF_NOREF`.
pub const RCUREF_NOREF: u32 = 0xffff_ffff;

/// Linux `rcuref_t`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RcuRef {
    refcnt: u32,
}

impl RcuRef {
    /// Linux `rcuref_init`. `cnt` is the initial held reference count.
    #[must_use]
    pub const fn new(cnt: u32) -> Self {
        Self {
            refcnt: cnt.wrapping_sub(1),
        }
    }

    /// Linux `rcuref_read`. Returns 0 when the counter is in the dead zone.
    #[must_use]
    pub fn read(&self) -> u32 {
        if self.refcnt >= RCUREF_RELEASED {
            0
        } else {
            self.refcnt.wrapping_add(1)
        }
    }

    /// Linux `rcuref_is_dead`.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.refcnt >= RCUREF_RELEASED && self.refcnt < RCUREF_NOREF
    }
}

fn add_negative(r: &mut RcuRef, delta: u32) -> bool {
    r.refcnt = r.refcnt.wrapping_add(delta);
    (r.refcnt as i32) < 0
}

/// Linux `rcuref_get`. Returns false when the object is already dead.
pub fn rcuref_get(r: &mut RcuRef) -> bool {
    if !add_negative(r, 1) {
        return true;
    }
    rcuref_get_slowpath(r)
}

/// Linux `rcuref_get_slowpath`.
pub fn rcuref_get_slowpath(r: &mut RcuRef) -> bool {
    if r.refcnt >= RCUREF_RELEASED {
        r.refcnt = RCUREF_DEAD;
        return false;
    }
    if r.refcnt > RCUREF_MAXREF {
        r.refcnt = RCUREF_SATURATED;
    }
    true
}

fn rcuref_put_slowpath(r: &mut RcuRef, cnt: u32) -> bool {
    if cnt == RCUREF_NOREF {
        r.refcnt = RCUREF_DEAD;
        return true;
    }
    if cnt >= RCUREF_RELEASED {
        r.refcnt = RCUREF_DEAD;
        return false;
    }
    if cnt > RCUREF_MAXREF {
        r.refcnt = RCUREF_SATURATED;
    }
    false
}

/// Linux `rcuref_put`. Returns true when this drop released the last reference.
pub fn rcuref_put(r: &mut RcuRef) -> bool {
    r.refcnt = r.refcnt.wrapping_sub(1);
    if (r.refcnt as i32) >= 0 {
        return false;
    }
    rcuref_put_slowpath(r, r.refcnt)
}

/// Linux `rcuref_put_rcusafe`. Same as [`rcuref_put`] in this single-threaded port.
pub fn rcuref_put_rcusafe(r: &mut RcuRef) -> bool {
    rcuref_put(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_get_put_marks_dead() {
        let mut r = RcuRef::new(1);
        assert_eq!(r.read(), 1);
        assert!(!r.is_dead());
        assert!(rcuref_get(&mut r));
        assert_eq!(r.read(), 2);
        assert!(!rcuref_put(&mut r));
        assert_eq!(r.read(), 1);
        assert!(rcuref_put(&mut r));
        assert!(r.is_dead());
        assert_eq!(r.read(), 0);
        assert!(!rcuref_get(&mut r));
        assert!(r.is_dead());
    }

    #[test]
    fn put_on_dead_stays_dead() {
        let mut r = RcuRef::new(1);
        assert!(rcuref_put(&mut r));
        assert!(!rcuref_put(&mut r));
        assert!(r.is_dead());
        assert_eq!(r.read(), 0);
    }

    #[test]
    fn saturation_leaks_and_blocks_release() {
        let mut r = RcuRef::new(RCUREF_MAXREF + 1);
        assert_eq!(r.read(), RCUREF_MAXREF + 1);
        assert!(rcuref_get(&mut r));
        assert_eq!(r.read(), RCUREF_SATURATED + 1);
        assert!(!rcuref_put(&mut r));
        assert_eq!(r.read(), RCUREF_SATURATED + 1);
        assert!(rcuref_get(&mut r));
    }

    #[test]
    fn rcusafe_matches_put() {
        let mut r = RcuRef::new(1);
        assert!(rcuref_put_rcusafe(&mut r));
        assert!(r.is_dead());
    }
}
