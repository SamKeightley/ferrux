// SPDX-License-Identifier: GPL-2.0-only
//! Error sequence counters matching Linux `lib/errseq.c`.
//!
//! An `errseq_t` packs a negated errno in the low bits, a seen flag, and a
//! counter. This port is single-threaded, so the Linux `cmpxchg` loops become
//! ordinary stores.

/// Linux `errseq_t`.
pub type Errseq = u32;

/// Linux `MAX_ERRNO`.
pub const MAX_ERRNO: u32 = 4095;

const ERRSEQ_SHIFT: u32 = 12;
const ERRSEQ_SEEN: u32 = 1 << ERRSEQ_SHIFT;
const ERRNO_MASK: u32 = ERRSEQ_SEEN - 1;
const ERRSEQ_CTR_INC: u32 = 1 << (ERRSEQ_SHIFT + 1);

fn errno_fits(err: i32) -> bool {
    err != 0 && err.unsigned_abs() <= MAX_ERRNO && err < 0
}

/// Linux `errseq_set`. Invalid errors leave the counter unchanged.
pub fn errseq_set(eseq: &mut Errseq, err: i32) -> Errseq {
    let old = *eseq;
    if !errno_fits(err) {
        return old;
    }
    let mut new = (old & !(ERRNO_MASK | ERRSEQ_SEEN)) | err.unsigned_abs();
    if old & ERRSEQ_SEEN != 0 {
        new = new.wrapping_add(ERRSEQ_CTR_INC);
    }
    if new != old {
        *eseq = new;
    }
    old
}

/// Linux `errseq_sample`. An unseen error samples as zero.
#[must_use]
pub fn errseq_sample(eseq: &Errseq) -> Errseq {
    let old = *eseq;
    if old & ERRSEQ_SEEN == 0 { 0 } else { old }
}

/// Linux `errseq_check`. Returns a negative errno, or 0 when unchanged.
#[must_use]
pub fn errseq_check(eseq: &Errseq, since: Errseq) -> i32 {
    let cur = *eseq;
    if cur == since {
        0
    } else {
        -((cur & ERRNO_MASK) as i32)
    }
}

/// Linux `errseq_check_and_advance`.
pub fn errseq_check_and_advance(eseq: &mut Errseq, since: &mut Errseq) -> i32 {
    let old = *eseq;
    if old == *since {
        return 0;
    }
    let new = old | ERRSEQ_SEEN;
    *eseq = new;
    *since = new;
    -((new & ERRNO_MASK) as i32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::Errno;

    #[test]
    fn zero_epoch_reports_no_error() {
        let mut eseq = 0;
        let mut since = 0;
        assert_eq!(errseq_sample(&eseq), 0);
        assert_eq!(errseq_check(&eseq, 0), 0);
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut since), 0);
        assert_eq!(since, 0);
    }

    #[test]
    fn set_records_error() {
        let mut eseq = 0;
        assert_eq!(errseq_set(&mut eseq, Errno::Io.kernel_code()), 0);
        assert_eq!(errseq_check(&eseq, 0), Errno::Io.kernel_code());
    }

    #[test]
    fn set_overwrites_error() {
        let mut eseq = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        errseq_set(&mut eseq, Errno::Nospc.kernel_code());
        assert_eq!(errseq_check(&eseq, 0), Errno::Nospc.kernel_code());
    }

    #[test]
    fn errno_range_extremes() {
        let mut lo = 0;
        let mut hi = 0;
        errseq_set(&mut lo, -1);
        assert_eq!(errseq_check(&lo, 0), -1);
        errseq_set(&mut hi, -(MAX_ERRNO as i32));
        assert_eq!(errseq_check(&hi, 0), -(MAX_ERRNO as i32));
    }

    #[test]
    fn sample_of_unseen_error_is_zero() {
        let mut eseq = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(errseq_sample(&eseq), 0);
    }

    #[test]
    fn new_sampler_sees_unseen_error() {
        let mut eseq = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        let since = errseq_sample(&eseq);
        assert_eq!(errseq_check(&eseq, since), Errno::Io.kernel_code());
    }

    #[test]
    fn check_and_advance_reports_once() {
        let mut eseq = 0;
        let mut since = errseq_sample(&eseq);
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Io.kernel_code()
        );
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut since), 0);
    }

    #[test]
    fn sample_after_seen_is_current() {
        let mut eseq = 0;
        let mut since = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Io.kernel_code()
        );
        let sample = errseq_sample(&eseq);
        assert_ne!(sample, 0);
        assert_eq!(errseq_check(&eseq, sample), 0);
    }

    #[test]
    fn new_error_after_advance() {
        let mut eseq = 0;
        let mut since = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Io.kernel_code()
        );
        errseq_set(&mut eseq, Errno::Nospc.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Nospc.kernel_code()
        );
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut since), 0);
    }

    #[test]
    fn same_error_reported_again_after_seen() {
        let mut eseq = 0;
        let mut since = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Io.kernel_code()
        );
        let seen_cursor = since;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(errseq_check(&eseq, since), Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Io.kernel_code()
        );
        assert_ne!(since, seen_cursor);
    }

    #[test]
    fn repeat_error_visible_to_all_cursors() {
        let mut eseq = 0;
        let mut cursor_a = 0;
        let mut cursor_b = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut cursor_a),
            Errno::Io.kernel_code()
        );
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut cursor_b),
            Errno::Io.kernel_code()
        );
        assert_eq!(errseq_check(&eseq, cursor_a), Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut cursor_a),
            Errno::Io.kernel_code()
        );
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut cursor_a), 0);
    }

    #[test]
    fn advance_stable_when_unchanged() {
        let mut eseq = 0;
        let mut since = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut since),
            Errno::Io.kernel_code()
        );
        let cursor = since;
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut since), 0);
        assert_eq!(since, cursor);
    }

    #[test]
    fn two_subscribers_independent() {
        let mut eseq = 0;
        let mut cursor_a = errseq_sample(&eseq);
        let mut cursor_b = errseq_sample(&eseq);
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut cursor_a),
            Errno::Io.kernel_code()
        );
        assert_eq!(errseq_check(&eseq, cursor_b), Errno::Io.kernel_code());
        assert_eq!(
            errseq_check_and_advance(&mut eseq, &mut cursor_b),
            Errno::Io.kernel_code()
        );
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut cursor_a), 0);
        assert_eq!(errseq_check_and_advance(&mut eseq, &mut cursor_b), 0);
    }

    #[test]
    fn invalid_set_leaves_value() {
        let mut eseq = 0;
        errseq_set(&mut eseq, Errno::Io.kernel_code());
        let before = eseq;
        assert_eq!(errseq_set(&mut eseq, 0), before);
        assert_eq!(eseq, before);
        assert_eq!(errseq_set(&mut eseq, -4096), before);
        assert_eq!(eseq, before);
        assert_eq!(errseq_set(&mut eseq, 5), before);
        assert_eq!(eseq, before);
    }
}
