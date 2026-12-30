// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-extcon`.

use ferrux_extcon::{ExtconCable, ExtconEvent, ExtconPropValue, ExtconRegistry};
use ferrux_types::{Errno, LogicalTick};

#[test]
fn attach_detach_transitions_and_duplicate_suppression() {
    let mut reg: ExtconRegistry<4, 8> = ExtconRegistry::new();
    assert!(!reg.is_connected(ExtconCable::Usb));
    assert_eq!(reg.event_count(), 0);

    // Detaching an already-detached cable is suppressed.
    assert!(!reg.set_state(ExtconCable::Usb, false, LogicalTick(10)));
    assert_eq!(reg.event_count(), 0);

    // Attach emits a transition event.
    assert!(reg.set_state(ExtconCable::Usb, true, LogicalTick(100)));
    assert!(reg.is_connected(ExtconCable::Usb));
    assert_eq!(reg.event_count(), 1);

    // Duplicate attach is suppressed.
    assert!(!reg.set_state(ExtconCable::Usb, true, LogicalTick(200)));
    assert_eq!(reg.event_count(), 1);

    // Detach emits a second transition event.
    assert!(reg.set_state(ExtconCable::Usb, false, LogicalTick(300)));
    assert!(!reg.is_connected(ExtconCable::Usb));
    assert_eq!(reg.event_count(), 2);

    assert_eq!(
        reg.pop_event(),
        Some(ExtconEvent {
            cable: ExtconCable::Usb,
            connected: true,
            timestamp_ns: 100
        })
    );
    assert_eq!(
        reg.pop_event(),
        Some(ExtconEvent {
            cable: ExtconCable::Usb,
            connected: false,
            timestamp_ns: 300
        })
    );
    assert_eq!(reg.pop_event(), None);
    assert_eq!(reg.verify_invariants(), Ok(()));
}

#[test]
fn property_updates_validation_and_capacity() {
    let mut reg: ExtconRegistry<2, 4> = ExtconRegistry::new();

    // Empty key rejected with EINVAL.
    assert_eq!(
        reg.set_property(ExtconCable::Hdmi, b"", ExtconPropValue::Bool(true)),
        Err(Errno::Einval)
    );

    // Insert two properties up to MAX_PROPS = 2.
    assert_eq!(
        reg.set_property(ExtconCable::Hdmi, b"hpd", ExtconPropValue::Bool(true)),
        Ok(())
    );
    assert_eq!(
        reg.set_property(ExtconCable::Hdmi, b"refresh_hz", ExtconPropValue::Uint(60)),
        Ok(())
    );
    assert_eq!(
        reg.get_property(ExtconCable::Hdmi, b"refresh_hz"),
        Some(ExtconPropValue::Uint(60))
    );

    // Updating an existing property succeeds even when full.
    assert_eq!(
        reg.set_property(ExtconCable::Hdmi, b"refresh_hz", ExtconPropValue::Uint(120)),
        Ok(())
    );
    assert_eq!(
        reg.get_property(ExtconCable::Hdmi, b"refresh_hz"),
        Some(ExtconPropValue::Uint(120))
    );

    // Adding a third distinct property returns ENOSPC.
    assert_eq!(
        reg.set_property(ExtconCable::Hdmi, b"lane_count", ExtconPropValue::Int(4)),
        Err(Errno::Enospc)
    );
    assert_eq!(reg.verify_invariants(), Ok(()));
}

#[test]
fn event_ring_overflow_and_deterministic_hash() {
    let mut r1: ExtconRegistry<4, 2> = ExtconRegistry::new();
    let mut r2: ExtconRegistry<4, 2> = ExtconRegistry::new();

    for (cable, ts) in [
        (ExtconCable::Usb, 10u64),
        (ExtconCable::Hdmi, 20),
        (ExtconCable::Dp, 30),
        (ExtconCable::Headphone, 40),
    ] {
        r1.set_state(cable, true, LogicalTick(ts));
        r2.set_state(cable, true, LogicalTick(ts));
    }

    assert_eq!(r1.event_count(), 2);
    assert_eq!(r1.dropped_events(), 2);
    assert_eq!(r1.hash_state(), r2.hash_state());

    // Only the two most recent events remain (Dp @ 30, Headphone @ 40).
    assert_eq!(
        r1.pop_event(),
        Some(ExtconEvent {
            cable: ExtconCable::Dp,
            connected: true,
            timestamp_ns: 30
        })
    );
    assert_eq!(
        r1.pop_event(),
        Some(ExtconEvent {
            cable: ExtconCable::Headphone,
            connected: true,
            timestamp_ns: 40
        })
    );
    assert_eq!(r1.pop_event(), None);
    assert_ne!(r1.hash_state(), r2.hash_state());
    assert_eq!(r1.verify_invariants(), Ok(()));
}
