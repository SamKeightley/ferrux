use ferrux_types::Errno;
use ferrux_wdtmux::{WatchdogBank, WatchdogState};

#[test]
fn validation_arm_kick_disarm_and_next_deadline() -> Result<(), Errno> {
    let mut bank: WatchdogBank<4> = WatchdogBank::new();
    assert_eq!(bank.next_deadline_ns(), None);
    assert_eq!(bank.state(0), Some(WatchdogState::Disarmed));
    assert_eq!(bank.state(4), None);
    assert_eq!(bank.remaining_ns(0, 0), None);
    assert_eq!(bank.remaining_ns(4, 0), None);

    assert_eq!(bank.arm(4, 100, 0), Err(Errno::Einval));
    assert_eq!(bank.arm(0, 0, 0), Err(Errno::Einval));
    assert_eq!(bank.kick(0, 10), Err(Errno::Einval));
    assert_eq!(bank.kick(4, 10), Err(Errno::Einval));
    assert_eq!(bank.disarm(4), Err(Errno::Einval));

    bank.arm(1, 100, 10)?; // deadline 110
    bank.arm(2, 50, 20)?; // deadline 70
    assert_eq!(bank.state(1), Some(WatchdogState::Armed));
    assert_eq!(bank.next_deadline_ns(), Some(70));
    assert_eq!(bank.remaining_ns(2, 40), Some(30));

    // Backward timestamp does not underflow.
    assert_eq!(bank.remaining_ns(2, 5), Some(65));

    // Kick slot 2 at t=50 -> deadline becomes 100.
    bank.kick(2, 50)?;
    assert_eq!(bank.next_deadline_ns(), Some(100));
    assert_eq!(bank.remaining_ns(2, 50), Some(50));

    // Disarm slot 2 -> earliest becomes slot 1 (110).
    bank.disarm(2)?;
    assert_eq!(bank.state(2), Some(WatchdogState::Disarmed));
    assert_eq!(bank.remaining_ns(2, 60), None);
    assert_eq!(bank.next_deadline_ns(), Some(110));
    Ok(())
}

#[test]
fn poll_expired_truncation_kick_after_expiry_and_rearm() -> Result<(), Errno> {
    let mut bank: WatchdogBank<4> = WatchdogBank::new();
    bank.arm(0, 10, 0)?; // deadline 10
    bank.arm(1, 20, 0)?; // deadline 20
    bank.arm(2, 30, 0)?; // deadline 30
    bank.arm(3, 100, 0)?; // deadline 100

    // Buffer holds only 2 indices, but 3 slots (0, 1, 2) expire at t=50.
    let mut out = [99usize; 2];
    let count = bank.poll_expired(50, &mut out);
    assert_eq!(count, 2);
    assert_eq!(out, [0, 1]);

    // All three newly expired slots are marked Expired.
    assert_eq!(bank.state(0), Some(WatchdogState::Expired));
    assert_eq!(bank.state(1), Some(WatchdogState::Expired));
    assert_eq!(bank.state(2), Some(WatchdogState::Expired));
    assert_eq!(bank.state(3), Some(WatchdogState::Armed));
    assert_eq!(bank.remaining_ns(2, 50), Some(0));
    assert_eq!(bank.next_deadline_ns(), Some(100));

    // Already expired slot rejects kick with Eperm.
    assert_eq!(bank.kick(2, 60), Err(Errno::Eperm));
    // Armed slot past deadline latches Expired and rejects kick with Eperm.
    assert_eq!(bank.kick(3, 100), Err(Errno::Eperm));
    assert_eq!(bank.state(3), Some(WatchdogState::Expired));

    // Re-arming after expiry works cleanly.
    bank.arm(2, 25, 60)?;
    assert_eq!(bank.state(2), Some(WatchdogState::Armed));
    assert_eq!(bank.remaining_ns(2, 60), Some(25));
    assert_eq!(bank.next_deadline_ns(), Some(85));
    Ok(())
}
