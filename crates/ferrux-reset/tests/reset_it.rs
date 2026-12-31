use ferrux_reset::{ResetController, ResetMode};
use ferrux_types::Errno;

#[test]
fn exclusive_and_shared_acquire_conflicts() {
    let mut ctl: ResetController<4> = ResetController::new();
    assert_eq!(ctl.register(1, true), Ok(()));
    assert_eq!(ctl.register(2, true), Ok(()));

    // Duplicate ID rejected.
    assert_eq!(ctl.register(1, false), Err(Errno::Eexist));

    // Exclusive acquire blocks both exclusive and shared second acquires.
    assert_eq!(ctl.acquire(1, ResetMode::Exclusive), Ok(()));
    assert_eq!(ctl.acquire(1, ResetMode::Exclusive), Err(Errno::Ebusy));
    assert_eq!(ctl.acquire(1, ResetMode::Shared), Err(Errno::Ebusy));

    // Release frees line so it can be re-acquired as Shared.
    assert_eq!(ctl.release(1), Ok(()));
    assert_eq!(ctl.release(1), Err(Errno::Einval));
    assert_eq!(ctl.acquire(1, ResetMode::Shared), Ok(()));

    // Shared line allows multiple Shared acquires but rejects Exclusive.
    assert_eq!(ctl.acquire(2, ResetMode::Shared), Ok(()));
    assert_eq!(ctl.acquire(2, ResetMode::Shared), Ok(()));
    assert_eq!(ctl.acquire(2, ResetMode::Exclusive), Err(Errno::Ebusy));
}

#[test]
fn refcounted_shared_deassert_assert_and_pulse() {
    let mut ctl: ResetController<4> = ResetController::new();
    assert_eq!(ctl.register(10, true), Ok(()));
    assert_eq!(ctl.acquire(10, ResetMode::Shared), Ok(()));
    assert_eq!(ctl.acquire(10, ResetMode::Shared), Ok(()));

    // First deassert brings line out of reset.
    assert_eq!(ctl.deassert(10), Ok(()));
    let st = ctl.status(10);
    assert!(matches!(st, Ok(s) if !s.asserted && s.deassert_count == 1));

    // Second deassert increments refcount to 2.
    assert_eq!(ctl.deassert(10), Ok(()));
    let st = ctl.status(10);
    assert!(matches!(st, Ok(s) if !s.asserted && s.deassert_count == 2));

    // First assert decrements to 1 -> shared line stays deasserted.
    assert_eq!(ctl.assert(10), Ok(()));
    let st = ctl.status(10);
    assert!(matches!(st, Ok(s) if !s.asserted && s.deassert_count == 1));

    // Pulse increments pulse_count.
    assert_eq!(ctl.reset_pulse(10), Ok(()));
    let st = ctl.status(10);
    assert!(matches!(st, Ok(s) if s.pulse_count == 1));

    // Second assert drops count to 0 -> shared line asserts.
    assert_eq!(ctl.assert(10), Ok(()));
    let st = ctl.status(10);
    assert!(matches!(st, Ok(s) if s.asserted && s.deassert_count == 0));

    // Third assert underflows -> EINVAL.
    assert_eq!(ctl.assert(10), Err(Errno::Einval));
}

#[test]
fn missing_ids_capacity_and_exclusive_assert() {
    let mut ctl: ResetController<1> = ResetController::new();
    assert_eq!(ctl.acquire(99, ResetMode::Exclusive), Err(Errno::Enoent));
    assert_eq!(ctl.release(99), Err(Errno::Enoent));
    assert_eq!(ctl.assert(99), Err(Errno::Enoent));
    assert_eq!(ctl.deassert(99), Err(Errno::Enoent));
    assert_eq!(ctl.reset_pulse(99), Err(Errno::Enoent));
    assert_eq!(ctl.status(99), Err(Errno::Enoent));

    assert_eq!(ctl.register(5, false), Ok(()));
    assert_eq!(ctl.register(6, false), Err(Errno::Enospc));

    assert_eq!(ctl.acquire(5, ResetMode::Exclusive), Ok(()));
    assert_eq!(ctl.assert(5), Ok(()));
    assert!(matches!(ctl.status(5), Ok(s) if s.asserted && s.deassert_count == 0));
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut ctl: ResetController<4> = ResetController::new();
        let _ = ctl.register(1, true);
        let _ = ctl.acquire(1, ResetMode::Shared);
        let _ = ctl.deassert(1);
        let _ = ctl.reset_pulse(1);
        ctl.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}
