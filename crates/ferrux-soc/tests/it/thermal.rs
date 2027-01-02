// SPDX-License-Identifier: GPL-2.0-only

use ferrux_soc::thermal::{CoolingAction, ThermalSubsystem, TripType};
use ferrux_types::Errno;

#[test]
fn monotonic_trip_validation_and_hysteresis_release() {
    let mut sub = ThermalSubsystem::new();
    let z = sub.add_zone(b"cpu_pkg", 40_000).unwrap_or(0);
    let t_active = sub
        .add_trip(z, TripType::Active, 60_000, 5_000)
        .unwrap_or(0);
    let t_passive = sub
        .add_trip(z, TripType::Passive, 75_000, 3_000)
        .unwrap_or(0);

    // Non-monotonic or duplicate trip temperatures rejected
    assert_eq!(
        sub.add_trip(z, TripType::Hot, 75_000, 2_000),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.add_trip(z, TripType::Hot, 50_000, 2_000),
        Err(Errno::Einval)
    );
    // Negative hysteresis rejected
    assert_eq!(
        sub.add_trip(z, TripType::Hot, 85_000, -1),
        Err(Errno::Einval)
    );

    // Register fan cooling device (0..=4) and bind trips
    let fan = sub.register_cooling_device(b"fan0", 4).unwrap_or(0);
    assert_eq!(sub.bind_cooling_device(z, t_active, fan, 1, 2), Ok(()));
    assert_eq!(sub.bind_cooling_device(z, t_passive, fan, 2, 10), Ok(())); // upper clamped to 4

    // Below active trip -> nothing triggered, fan at 0
    let e = sub
        .evaluate_zone(z, 59_000)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(e.triggered_ids(), &[]);
    assert_eq!(
        e.cooling_actions(),
        &[CoolingAction {
            cdev_id: fan,
            recommended_state: 0,
        }]
    );

    // Hits active trip (60_000) -> fan state 2
    let e = sub
        .evaluate_zone(z, 60_000)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(e.triggered_ids(), &[t_active]);
    assert_eq!(sub.cooling_state(fan), Ok(2));

    // Drops to 55_000 (at release boundary 60_000 - 5_000): hysteresis keeps trip active
    let e = sub
        .evaluate_zone(z, 55_000)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(e.triggered_ids(), &[t_active]);
    assert_eq!(sub.cooling_state(fan), Ok(2));

    // Drops to 54_999 (< release boundary): trip releases, fan returns to 0
    let e = sub
        .evaluate_zone(z, 54_999)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(e.triggered_ids(), &[]);
    assert_eq!(sub.cooling_state(fan), Ok(0));

    // Crosses both trips -> highest bound upper_state (clamped to 4)
    let e = sub
        .evaluate_zone(z, 76_000)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(e.triggered_ids(), &[t_active, t_passive]);
    assert_eq!(sub.cooling_state(fan), Ok(4));
    assert!(!e.critical_shutdown);
    assert!(sub.verify_invariants());
}

#[test]
fn cooling_state_clamping_and_critical_shutdown_latch() {
    let mut sub = ThermalSubsystem::new();
    let z = sub.add_zone(b"soc", 30_000).unwrap_or(0);
    let _t_hot = sub.add_trip(z, TripType::Hot, 85_000, 5_000).unwrap_or(0);
    let t_crit = sub
        .add_trip(z, TripType::Critical, 95_000, 5_000)
        .unwrap_or(0);

    let cdev = sub.register_cooling_device(b"throttle", 3).unwrap_or(0);
    assert_eq!(sub.set_cooling_state(cdev, 99), Ok(3));
    assert_eq!(sub.cooling_state(cdev), Ok(3));
    assert_eq!(sub.set_cooling_state(cdev, 0), Ok(0));

    // Reach critical temperature -> critical shutdown latches
    let e = sub
        .evaluate_zone(z, 96_000)
        .unwrap_or_else(|_| unreachable!());
    assert!(e.critical_shutdown);
    assert!(e.triggered_ids().contains(&t_crit));
    assert_eq!(sub.is_critical_latched(z), Ok(true));

    // Cool far below release threshold -> critical latch remains set
    let e = sub
        .evaluate_zone(z, 25_000)
        .unwrap_or_else(|_| unreachable!());
    assert!(e.triggered_ids().is_empty());
    assert!(e.critical_shutdown);
    assert_eq!(sub.is_critical_latched(z), Ok(true));
    assert!(sub.verify_invariants());
}

#[test]
fn hash_state_is_deterministic() {
    let run = || {
        let mut sub = ThermalSubsystem::new();
        let z = sub.add_zone(b"nvme", 35_000).unwrap_or(0);
        let t = sub
            .add_trip(z, TripType::Active, 65_000, 3_000)
            .unwrap_or(0);
        let c = sub.register_cooling_device(b"nvme_fan", 5).unwrap_or(0);
        let _ = sub.bind_cooling_device(z, t, c, 1, 3);
        let h0 = sub.hash_state();
        let _ = sub.evaluate_zone(z, 70_000);
        let h1 = sub.hash_state();
        (h0, h1, sub.cooling_state(c))
    };

    let (a0, a1, as0) = run();
    let (b0, b1, bs0) = run();
    assert_eq!((a0, a1, as0), (b0, b1, bs0));
    assert_ne!(a0, a1);
    assert_eq!(as0, Ok(3));
}
