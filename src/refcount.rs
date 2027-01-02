// SPDX-License-Identifier: GPL-2.0
//! Saturating reference counts matching Linux `include/linux/refcount.h`.
//!
//! The counter saturates at [`REFCOUNT_SATURATED`] and stays there. This port
//! is single-threaded, so the Linux `cmpxchg` loops become ordinary updates.
//! Saturation is reported instead of `WARN`.

/// Linux `REFCOUNT_MAX`.
pub const REFCOUNT_MAX: i32 = i32::MAX;
/// Linux `REFCOUNT_SATURATED` (`INT_MIN / 2`).
pub const REFCOUNT_SATURATED: i32 = i32::MIN / 2;

/// Linux `enum refcount_saturation_type`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefcountSaturation {
    /// Overflow on `add_not_zero`.
    AddNotZeroOvf,
    /// Overflow on `add`.
    AddOvf,
    /// Addition on a zero count.
    AddUaf,
    /// Underflow on subtract.
    SubUaf,
    /// Decrement hit zero.
    DecLeak,
}

/// Linux `refcount_t`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refcount {
    refs: i32,
}

impl Refcount {
    /// Linux `REFCOUNT_INIT`.
    #[must_use]
    pub const fn new(n: i32) -> Self {
        Self { refs: n }
    }

    /// Linux `refcount_set`.
    pub fn set(&mut self, n: i32) {
        self.refs = n;
    }

    /// Linux `refcount_read`.
    #[must_use]
    pub fn read(&self) -> u32 {
        self.refs as u32
    }

    fn saturate(&mut self, _kind: RefcountSaturation) {
        self.refs = REFCOUNT_SATURATED;
    }

    fn saturated(&self) -> bool {
        self.refs == REFCOUNT_SATURATED
    }
}

/// Linux `refcount_add_not_zero`. Returns false when the count is 0.
pub fn refcount_add_not_zero(i: i32, r: &mut Refcount) -> bool {
    let old = r.refs;
    if old == 0 {
        return false;
    }
    r.refs = old.wrapping_add(i);
    if old < 0 || old.wrapping_add(i) < 0 {
        r.saturate(RefcountSaturation::AddNotZeroOvf);
    }
    true
}

/// Linux `refcount_add_not_zero` with an upper limit.
pub fn refcount_add_not_zero_limited(i: i32, r: &mut Refcount, limit: i32) -> bool {
    let old = r.refs;
    if old == 0 {
        return false;
    }
    if i64::from(i) > i64::from(limit) - i64::from(old) {
        return false;
    }
    r.refs = old.wrapping_add(i);
    if old < 0 || old.wrapping_add(i) < 0 {
        r.saturate(RefcountSaturation::AddNotZeroOvf);
    }
    true
}

/// Linux `refcount_inc_not_zero`.
pub fn refcount_inc_not_zero(r: &mut Refcount) -> bool {
    refcount_add_not_zero(1, r)
}

/// Linux `refcount_add`.
pub fn refcount_add(i: i32, r: &mut Refcount) {
    let old = r.refs;
    r.refs = old.wrapping_add(i);
    if old == 0 {
        r.saturate(RefcountSaturation::AddUaf);
    } else if old < 0 || old.wrapping_add(i) < 0 {
        r.saturate(RefcountSaturation::AddOvf);
    }
}

/// Linux `refcount_inc`.
pub fn refcount_inc(r: &mut Refcount) {
    refcount_add(1, r);
}

/// Linux `refcount_sub_and_test`. Returns true when the new count is 0.
pub fn refcount_sub_and_test(i: i32, r: &mut Refcount) -> bool {
    let old = r.refs;
    r.refs = old.wrapping_sub(i);
    if old > 0 && old == i {
        return true;
    }
    if old <= 0 || old.wrapping_sub(i) < 0 {
        r.saturate(RefcountSaturation::SubUaf);
    }
    false
}

/// Linux `refcount_dec_and_test`.
pub fn refcount_dec_and_test(r: &mut Refcount) -> bool {
    refcount_sub_and_test(1, r)
}

/// Linux `refcount_dec`.
pub fn refcount_dec(r: &mut Refcount) {
    let old = r.refs;
    r.refs = old.wrapping_sub(1);
    if old <= 1 {
        r.saturate(RefcountSaturation::DecLeak);
    }
}

/// Linux `refcount_dec_if_one`.
pub fn refcount_dec_if_one(r: &mut Refcount) -> bool {
    if r.refs == 1 {
        r.refs = 0;
        true
    } else {
        false
    }
}

/// Linux `refcount_dec_not_one`.
pub fn refcount_dec_not_one(r: &mut Refcount) -> bool {
    if r.saturated() {
        return true;
    }
    if r.refs == 1 {
        return false;
    }
    let new = (r.refs as u32).wrapping_sub(1);
    if new > r.refs as u32 {
        r.saturate(RefcountSaturation::SubUaf);
        return true;
    }
    r.refs = new as i32;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_inc_and_dec_and_test() {
        let mut r = Refcount::new(1);
        assert_eq!(r.read(), 1);
        refcount_inc(&mut r);
        assert_eq!(r.read(), 2);
        assert!(!refcount_dec_and_test(&mut r));
        assert_eq!(r.read(), 1);
        assert!(refcount_dec_and_test(&mut r));
        assert_eq!(r.read(), 0);
    }

    #[test]
    fn inc_not_zero_rejects_zero() {
        let mut r = Refcount::new(0);
        assert!(!refcount_inc_not_zero(&mut r));
        assert_eq!(r.read(), 0);
        r.set(1);
        assert!(refcount_inc_not_zero(&mut r));
        assert_eq!(r.read(), 2);
    }

    #[test]
    fn add_on_zero_saturates() {
        let mut r = Refcount::new(0);
        refcount_inc(&mut r);
        assert_eq!(r.read(), REFCOUNT_SATURATED as u32);
        refcount_inc(&mut r);
        assert_eq!(r.read(), REFCOUNT_SATURATED as u32);
    }

    #[test]
    fn overflow_saturates() {
        let mut r = Refcount::new(REFCOUNT_MAX);
        refcount_inc(&mut r);
        assert_eq!(r.read(), REFCOUNT_SATURATED as u32);
        assert!(refcount_add_not_zero(1, &mut r));
        assert_eq!(r.read(), REFCOUNT_SATURATED as u32);
    }

    #[test]
    fn dec_underflow_saturates() {
        let mut r = Refcount::new(0);
        refcount_dec(&mut r);
        assert_eq!(r.read(), REFCOUNT_SATURATED as u32);
        let mut live = Refcount::new(1);
        refcount_dec(&mut live);
        assert_eq!(live.read(), REFCOUNT_SATURATED as u32);
        assert!(!refcount_dec_and_test(&mut Refcount::new(0)));
    }

    #[test]
    fn dec_if_one_and_not_one() {
        let mut r = Refcount::new(2);
        assert!(!refcount_dec_if_one(&mut r));
        assert!(refcount_dec_not_one(&mut r));
        assert_eq!(r.read(), 1);
        assert!(!refcount_dec_not_one(&mut r));
        assert!(refcount_dec_if_one(&mut r));
        assert_eq!(r.read(), 0);
    }

    #[test]
    fn limited_add_respects_limit() {
        let mut r = Refcount::new(3);
        assert!(!refcount_add_not_zero_limited(2, &mut r, 4));
        assert_eq!(r.read(), 3);
        assert!(refcount_add_not_zero_limited(1, &mut r, 4));
        assert_eq!(r.read(), 4);

        // Saturated/negative counts and extreme limits must not overflow.
        let mut sat = Refcount::new(REFCOUNT_SATURATED);
        assert!(refcount_add_not_zero_limited(1, &mut sat, REFCOUNT_MAX));
        assert_eq!(sat.read(), REFCOUNT_SATURATED as u32);
        let mut pos = Refcount::new(1);
        assert!(!refcount_add_not_zero_limited(1, &mut pos, i32::MIN));
    }

    #[test]
    fn sub_and_test_releases_exact_count() {
        let mut r = Refcount::new(5);
        assert!(!refcount_sub_and_test(2, &mut r));
        assert_eq!(r.read(), 3);
        assert!(refcount_sub_and_test(3, &mut r));
        assert_eq!(r.read(), 0);
    }
}
