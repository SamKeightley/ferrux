use ferrux_backoff::{BreakerState, CircuitBreaker, ExpBackoff};
use ferrux_types::Errno;

#[test]
fn invalid_configs_rejected() {
    assert_eq!(ExpBackoff::new(0, 100, 3), Err(Errno::Einval));
    assert_eq!(ExpBackoff::new(200, 100, 3), Err(Errno::Einval));
    assert!(ExpBackoff::new(100, 100, 0).is_ok());

    assert_eq!(CircuitBreaker::new(0, 1, 100), Err(Errno::Einval));
    assert_eq!(CircuitBreaker::new(1, 0, 100), Err(Errno::Einval));
    assert_eq!(CircuitBreaker::new(0, 0, 100), Err(Errno::Einval));
    assert!(CircuitBreaker::new(1, 1, 0).is_ok());
}

#[test]
fn backoff_doubling_cap_exhaustion_and_reset() {
    let mut bo = match ExpBackoff::new(10, 35, 5) {
        Ok(b) => b,
        Err(_) => panic!("valid config"),
    };
    assert_eq!(bo.attempts(), 0);
    assert_eq!(bo.next_delay(), Some(10));
    assert_eq!(bo.next_delay(), Some(20));
    assert_eq!(bo.next_delay(), Some(35));
    assert_eq!(bo.next_delay(), Some(35));
    assert_eq!(bo.next_delay(), Some(35));
    assert_eq!(bo.next_delay(), None);
    assert_eq!(bo.attempts(), 5);

    bo.reset();
    assert_eq!(bo.attempts(), 0);
    assert_eq!(bo.next_delay(), Some(10));
}

#[test]
fn backoff_jitter_deterministic_and_bounded() {
    let mut a = match ExpBackoff::new(100, 1_000, 6) {
        Ok(b) => b,
        Err(_) => panic!("valid config"),
    };
    let mut b = a;
    let expected = [100u64, 200, 400, 800, 1_000, 1_000].into_iter();
    let seed = 0x1234_5678_9abc_def0;

    for nominal in expected {
        let da = a.next_delay_jittered(seed);
        let db = b.next_delay_jittered(seed);
        assert_eq!(da, db);
        let d = match da {
            Some(v) => v,
            None => panic!("expected delay"),
        };
        assert!(d >= nominal / 2);
        assert!(d <= nominal);
        assert!(d <= 1_000);
    }
    assert_eq!(a.next_delay_jittered(seed), None);
}

#[test]
fn circuit_breaker_lifecycle_and_backward_time() {
    let mut cb = match CircuitBreaker::new(3, 2, 1_000) {
        Ok(c) => c,
        Err(_) => panic!("valid config"),
    };

    assert_eq!(cb.state(0), BreakerState::Closed);
    assert!(cb.allow_request(0));

    // Success resets consecutive failures in Closed state.
    cb.record_failure(10);
    cb.record_failure(20);
    cb.record_success();
    cb.record_failure(30);
    cb.record_failure(40);
    assert_eq!(cb.state(40), BreakerState::Closed);

    // Third consecutive failure opens breaker at t = 50.
    cb.record_failure(50);
    assert_eq!(cb.state(50), BreakerState::Open);
    assert!(!cb.allow_request(50));

    // Backward timestamp must stay Open without underflow.
    assert_eq!(cb.state(10), BreakerState::Open);
    assert!(!cb.allow_request(10));

    // Still Open just before cooldown expires, HalfOpen at t = 1050.
    assert_eq!(cb.state(1_049), BreakerState::Open);
    assert_eq!(cb.state(1_050), BreakerState::HalfOpen);
    assert!(cb.allow_request(1_050));

    // Failure in HalfOpen re-opens at t = 1100.
    cb.record_failure(1_100);
    assert_eq!(cb.state(1_100), BreakerState::Open);
    assert!(!cb.allow_request(2_099));

    // Cooldown elapses again at t = 2100 -> HalfOpen -> 2 successes -> Closed.
    assert!(cb.allow_request(2_100));
    cb.record_success();
    assert_eq!(cb.state(2_100), BreakerState::HalfOpen);
    cb.record_success();
    assert_eq!(cb.state(2_100), BreakerState::Closed);

    // Reset from Open restores Closed immediately.
    cb.record_failure(3_000);
    cb.record_failure(3_001);
    cb.record_failure(3_002);
    assert_eq!(cb.state(3_002), BreakerState::Open);
    cb.reset();
    assert_eq!(cb.state(3_002), BreakerState::Closed);
    assert!(cb.allow_request(3_002));
}
