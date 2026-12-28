// SPDX-License-Identifier: GPL-2.0
//! One-shot helpers matching Linux `include/linux/once.h`.
//!
//! This port is single-threaded, so the Linux spinlock and mutex collapse to
//! ordinary flag checks. Jump-label patching and `get_random_once` stay out
//! because this port has no static keys and no RNG.

use crate::errno::Errno;

/// Linux `ONCE_NOT_STARTED`.
pub const ONCE_NOT_STARTED: i32 = 0;
/// Linux `ONCE_RUNNING`.
pub const ONCE_RUNNING: i32 = 1;
/// Linux `ONCE_COMPLETED`.
pub const ONCE_COMPLETED: i32 = 2;

/// Flag used by `DO_ONCE` and `DO_ONCE_LITE`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Once {
    done: bool,
}

impl Once {
    /// Create an unused once flag.
    #[must_use]
    pub const fn new() -> Self {
        Self { done: false }
    }

    /// Whether the one-shot function has already run.
    #[must_use]
    pub fn done(&self) -> bool {
        self.done
    }
}

/// Linux `DO_ONCE`. Returns true when `func` ran on this call.
pub fn do_once<F>(once: &mut Once, func: F) -> bool
where
    F: FnOnce(),
{
    if once.done {
        return false;
    }
    func();
    once.done = true;
    true
}

/// Linux `DO_ONCE_SLEEPABLE`. Same as [`do_once`] in this single-threaded port.
pub fn do_once_sleepable<F>(once: &mut Once, func: F) -> bool
where
    F: FnOnce(),
{
    do_once(once, func)
}

/// Linux `__ONCE_LITE`. Returns true on the first call.
pub fn once_lite(once: &mut Once) -> bool {
    if once.done {
        false
    } else {
        once.done = true;
        true
    }
}

/// Linux `DO_ONCE_LITE`. Returns true when `func` ran on this call.
pub fn do_once_lite<F>(once: &mut Once, func: F) -> bool
where
    F: FnOnce(),
{
    if once_lite(once) {
        func();
        true
    } else {
        false
    }
}

/// Linux `DO_ONCE_LITE_IF`. Returns the condition, matching the C macro.
pub fn do_once_lite_if<F>(once: &mut Once, condition: bool, func: F) -> bool
where
    F: FnOnce(),
{
    if condition && once_lite(once) {
        func();
    }
    condition
}

/// Linux `struct once` for `call_once`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallOnce {
    state: i32,
}

impl CallOnce {
    /// Linux `once_init`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ONCE_NOT_STARTED,
        }
    }

    /// Current `call_once` state.
    #[must_use]
    pub fn state(&self) -> i32 {
        self.state
    }
}

impl Default for Once {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for CallOnce {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux `call_once`.
///
/// A negative callback result leaves the state at `ONCE_NOT_STARTED` so a
/// later call can retry. A completed callback makes later calls return 0.
pub fn call_once<F>(once: &mut CallOnce, cb: F) -> Result<i32, Errno>
where
    F: FnOnce(&mut CallOnce) -> i32,
{
    if once.state == ONCE_COMPLETED {
        return Ok(0);
    }
    if once.state != ONCE_NOT_STARTED {
        return Err(Errno::Inval);
    }
    once.state = ONCE_RUNNING;
    let r = cb(once);
    if r < 0 {
        once.state = ONCE_NOT_STARTED;
    } else {
        once.state = ONCE_COMPLETED;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn do_once_runs_only_once() {
        let mut once = Once::new();
        let mut calls = 0u32;
        assert!(do_once(&mut once, || calls += 1));
        assert!(!do_once(&mut once, || calls += 1));
        assert!(!do_once_sleepable(&mut once, || calls += 1));
        assert_eq!(calls, 1);
        assert!(once.done());
    }

    #[test]
    fn once_lite_and_condition() {
        let mut once = Once::new();
        assert!(once_lite(&mut once));
        assert!(!once_lite(&mut once));

        let mut gated = Once::new();
        let mut calls = 0u32;
        assert!(!do_once_lite_if(&mut gated, false, || calls += 1));
        assert_eq!(calls, 0);
        assert!(!gated.done());
        assert!(do_once_lite_if(&mut gated, true, || calls += 1));
        assert!(do_once_lite_if(&mut gated, true, || calls += 1));
        assert_eq!(calls, 1);
        assert!(do_once_lite(&mut Once::new(), || {}));
    }

    #[test]
    fn call_once_retries_after_failure() {
        let mut once = CallOnce::new();
        assert_eq!(once.state(), ONCE_NOT_STARTED);
        assert_eq!(call_once(&mut once, |_| -1), Ok(-1));
        assert_eq!(once.state(), ONCE_NOT_STARTED);
        assert_eq!(call_once(&mut once, |_| 7), Ok(7));
        assert_eq!(once.state(), ONCE_COMPLETED);
        assert_eq!(call_once(&mut once, |_| 9), Ok(0));
    }

    #[test]
    fn call_once_rejects_running_state() {
        let mut once = CallOnce::new();
        let err = call_once(&mut once, |state| {
            assert_eq!(state.state(), ONCE_RUNNING);
            let nested = call_once(state, |_| 1);
            assert_eq!(nested, Err(Errno::Inval));
            0
        });
        assert_eq!(err, Ok(0));
    }
}
