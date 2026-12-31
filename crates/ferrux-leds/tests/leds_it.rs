// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-leds`.

use ferrux_leds::{LedRegistry, LedTrigger};
use ferrux_types::Errno;

#[test]
fn register_capacity_duplicate_and_unregister() {
    let mut reg: LedRegistry<2> = LedRegistry::new();

    // Invalid names and zero max_brightness rejected with EINVAL.
    assert_eq!(reg.register(b"", 255), Err(Errno::Einval));
    assert_eq!(reg.register(b"led0", 0), Err(Errno::Einval));

    assert_eq!(reg.register(b"pwr", 255), Ok(()));
    assert_eq!(reg.register(b"pwr", 128), Err(Errno::Eexist));
    assert_eq!(reg.register(b"act", 1), Ok(()));
    assert_eq!(reg.register(b"net", 100), Err(Errno::Enospc));
    assert_eq!(reg.len(), 2);

    let removed = reg.unregister(b"pwr").unwrap();
    assert_eq!(removed.name_bytes(), b"pwr");
    assert_eq!(reg.unregister(b"pwr"), Err(Errno::Enoent));
    assert_eq!(reg.len(), 1);

    // Slot is now free for a new device.
    assert_eq!(reg.register(b"net", 100), Ok(()));
    assert_eq!(reg.verify_invariants(), Ok(()));
}

#[test]
fn brightness_clamping_and_trigger_binding() {
    let mut reg: LedRegistry<4> = LedRegistry::new();
    reg.register(b"status", 100).unwrap();
    let h0 = reg.hash_state();

    // Clamps values above max_brightness.
    assert_eq!(reg.set_brightness(b"status", 250), Ok(100));
    assert_eq!(reg.get(b"status").unwrap().brightness, 100);
    assert_eq!(reg.sample_blink_state(b"status", 0), Ok(true));

    assert_eq!(reg.set_brightness(b"status", 0), Ok(0));
    assert_eq!(reg.sample_blink_state(b"status", 0), Ok(false));

    // Missing device -> ENOENT.
    assert_eq!(reg.set_brightness(b"missing", 1), Err(Errno::Enoent));
    assert_eq!(
        reg.set_trigger(b"missing", LedTrigger::Heartbeat),
        Err(Errno::Enoent)
    );
    assert_eq!(reg.sample_blink_state(b"missing", 0), Err(Errno::Enoent));

    // Binding non-timer trigger clears any configured blink timings.
    reg.set_blink(b"status", 200, 300).unwrap();
    assert_eq!(reg.get(b"status").unwrap().trigger, LedTrigger::Timer);
    assert!(reg.get(b"status").unwrap().blink.is_some());

    reg.set_trigger(b"status", LedTrigger::Disk).unwrap();
    assert_eq!(reg.get(b"status").unwrap().trigger, LedTrigger::Disk);
    assert!(reg.get(b"status").unwrap().blink.is_none());

    assert_ne!(reg.hash_state(), h0);
    assert_eq!(reg.verify_invariants(), Ok(()));
}

#[test]
fn blink_phase_math_and_deterministic_hash() {
    let mut r1: LedRegistry<4> = LedRegistry::new();
    let mut r2: LedRegistry<4> = LedRegistry::new();

    r1.register(b"led0", 1).unwrap();
    r2.register(b"led0", 1).unwrap();
    r1.set_blink(b"led0", 100, 400).unwrap(); // 500 ms period: [0..100) on, [100..500) off
    r2.set_blink(b"led0", 100, 400).unwrap();
    assert_eq!(r1.hash_state(), r2.hash_state());

    assert_eq!(r1.sample_blink_state(b"led0", 0), Ok(true));
    assert_eq!(r1.sample_blink_state(b"led0", 99), Ok(true));
    assert_eq!(r1.sample_blink_state(b"led0", 100), Ok(false));
    assert_eq!(r1.sample_blink_state(b"led0", 499), Ok(false));
    assert_eq!(r1.sample_blink_state(b"led0", 500), Ok(true));
    assert_eq!(r1.sample_blink_state(b"led0", 599), Ok(true));
    assert_eq!(r1.sample_blink_state(b"led0", 600), Ok(false));

    // Degenerate blink cases: delay_on == 0 -> always off, delay_off == 0 -> always on.
    r1.set_blink(b"led0", 0, 500).unwrap();
    assert_eq!(r1.sample_blink_state(b"led0", 0), Ok(false));
    r1.set_blink(b"led0", 500, 0).unwrap();
    assert_eq!(r1.sample_blink_state(b"led0", 9999), Ok(true));
    assert_ne!(r1.hash_state(), r2.hash_state());
}
