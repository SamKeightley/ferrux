use ferrux_siox::{SIOX_MAX_FRAME_BYTES, SioxBus, status_counter};
use ferrux_types::Errno;

#[test]
fn frame_size_validation_and_registration_errors() {
    let mut bus: SioxBus<2> = SioxBus::new();
    assert!(bus.is_empty());

    // Invalid frame lengths rejected with EINVAL.
    assert_eq!(bus.register(1, 0, 4), Err(Errno::Einval));
    assert_eq!(bus.register(1, 4, 0), Err(Errno::Einval));
    assert_eq!(
        bus.register(1, SIOX_MAX_FRAME_BYTES + 1, 4),
        Err(Errno::Einval)
    );
    assert_eq!(
        bus.register(1, 4, SIOX_MAX_FRAME_BYTES + 1),
        Err(Errno::Einval)
    );

    assert_eq!(bus.register(1, 2, 4), Ok(()));
    assert_eq!(bus.register(1, 2, 4), Err(Errno::Eexist));
    assert_eq!(bus.register(2, 1, 16), Ok(()));
    assert_eq!(bus.register(3, 1, 1), Err(Errno::Enospc));
    assert_eq!(bus.len(), 2);

    assert_eq!(bus.get_device(99), Err(Errno::Enoent));
    assert_eq!(bus.set_output_len(99, 4), Err(Errno::Enoent));
    assert_eq!(bus.set_output_len(1, 0), Err(Errno::Einval));
    assert_eq!(bus.set_output_len(1, 8), Ok(()));
    assert_eq!(bus.get_device(1).map(|d| d.out_bytes), Ok(8));
}

#[test]
fn status_counter_rotation_and_watchdog_errors() {
    let mut bus: SioxBus<2> = SioxBus::new();
    assert_eq!(bus.register(7, 4, 4), Ok(()));
    assert_eq!(bus.sync_step(99, 0), Err(Errno::Enoent));

    // Seed initial counter at 14 (with high status bits set to verify masking).
    assert_eq!(bus.sync_step(7, 0xA0 | 14), Ok(true));
    assert_eq!(bus.sync_step(7, 0xB0 | 15), Ok(true));
    // Wraps cleanly from 15 -> 0.
    assert_eq!(bus.sync_step(7, 0xC0), Ok(true));
    assert_eq!(bus.get_device(7).map(|d| d.watchdog_errors), Ok(0));
    assert_eq!(
        bus.get_device(7).map(|d| status_counter(d.status_curr)),
        Ok(0)
    );

    // Stale counter (0 -> 0) increments watchdog_errors.
    assert_eq!(bus.sync_step(7, 0xD0), Ok(false));
    assert_eq!(bus.get_device(7).map(|d| d.watchdog_errors), Ok(1));

    // Skipped counter (0 -> 3) increments watchdog_errors.
    assert_eq!(bus.sync_step(7, 0xD0 | 3), Ok(false));
    assert_eq!(bus.get_device(7).map(|d| d.watchdog_errors), Ok(2));

    // Resumes cleanly on next expected value (3 -> 4).
    assert_eq!(bus.sync_step(7, 0xD0 | 4), Ok(true));
    assert_eq!(bus.get_device(7).map(|d| d.watchdog_errors), Ok(2));
}

#[test]
fn hash_state_is_deterministic() {
    let mut b1: SioxBus<2> = SioxBus::new();
    let mut b2: SioxBus<2> = SioxBus::new();

    for b in [&mut b1, &mut b2] {
        let _ = b.register(1, 2, 2);
        let _ = b.sync_step(1, 0x05);
        let _ = b.sync_step(1, 0x06);
    }
    assert_eq!(b1.state_hash(), b2.state_hash());

    let _ = b2.sync_step(1, 0x06); // stale -> watchdog error
    assert_ne!(b1.state_hash(), b2.state_hash());
}
