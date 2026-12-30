use ferrux_powercap::{PowerConstraint, PowercapTable, energy_delta};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn energy_wraparound_and_delta_math() {
    assert_eq!(energy_delta(100, 250, 1000), Ok(150));
    assert_eq!(energy_delta(900, 50, 1000), Ok(150));
    assert_eq!(energy_delta(500, 500, 1000), Ok(0));
    assert_eq!(energy_delta(10, 20, 0), Err(Errno::Einval));
    assert_eq!(energy_delta(1000, 20, 1000), Err(Errno::Einval));
    assert_eq!(energy_delta(10, 1000, 1000), Err(Errno::Einval));

    let mut table = PowercapTable::<4, 2>::new();
    assert_eq!(table.register_zone(0, 1000, true), Ok(()));
    assert_eq!(table.update_energy(0, 900), Ok(900));
    assert_eq!(table.update_energy(0, 250), Ok(150));
    assert_eq!(table.get_zone(0).map(|z| z.energy_uj), Some(150));
    assert_eq!(table.update_energy(99, 10), Err(Errno::Enoent));
}

#[test]
fn constraint_bounds_and_update() {
    let mut table = PowercapTable::<2, 2>::new();
    assert_eq!(table.register_zone(1, 5000, true), Ok(()));

    let invalid_max = PowerConstraint {
        id: 0,
        power_limit_uw: 0,
        time_window_us: 1000,
        max_power_uw: 0,
        enabled: true,
    };
    assert_eq!(table.set_constraint(1, invalid_max), Err(Errno::Einval));

    let over_limit = PowerConstraint {
        id: 0,
        power_limit_uw: 50_000_001,
        time_window_us: 1_000_000,
        max_power_uw: 50_000_000,
        enabled: true,
    };
    assert_eq!(table.set_constraint(1, over_limit), Err(Errno::Erange));

    let c0 = PowerConstraint {
        id: 0,
        power_limit_uw: 45_000_000,
        time_window_us: 1_000_000,
        max_power_uw: 50_000_000,
        enabled: true,
    };
    assert_eq!(table.set_constraint(1, c0), Ok(()));
    assert_eq!(table.get_constraint(1, 0), Some(c0));

    // Updating existing constraint ID replaces it in place
    let c0_updated = PowerConstraint {
        power_limit_uw: 35_000_000,
        ..c0
    };
    assert_eq!(table.set_constraint(1, c0_updated), Ok(()));
    assert_eq!(
        table.get_constraint(1, 0).map(|c| c.power_limit_uw),
        Some(35_000_000)
    );
    assert_eq!(table.get_zone(1).map(|z| z.constraint_count()), Some(1));

    // Filling remaining slot and overflowing returns ENOSPC
    let c1 = PowerConstraint { id: 1, ..c0 };
    let c2 = PowerConstraint { id: 2, ..c0 };
    assert_eq!(table.set_constraint(1, c1), Ok(()));
    assert_eq!(table.set_constraint(1, c2), Err(Errno::Enospc));
}

#[test]
fn zone_enable_disable_and_error_paths() {
    let mut table = PowercapTable::<1, 1>::new();
    assert!(table.is_empty());
    assert_eq!(table.register_zone(7, 0, true), Err(Errno::Einval));
    assert_eq!(table.register_zone(7, 10_000, true), Ok(()));
    assert_eq!(table.register_zone(7, 10_000, false), Err(Errno::Eexist));
    assert_eq!(table.register_zone(8, 10_000, true), Err(Errno::Enospc));

    assert_eq!(table.set_zone_enabled(7, false), Ok(()));
    assert_eq!(table.get_zone(7).map(|z| z.enabled), Some(false));
    assert_eq!(table.set_zone_enabled(99, true), Err(Errno::Enoent));
    assert_eq!(table.get_constraint(99, 0), None);
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let mut t1 = PowercapTable::<2, 2>::new();
    let mut t2 = PowercapTable::<2, 2>::new();
    assert_eq!(t1.register_zone(0, 1000, true), Ok(()));
    assert_eq!(t2.register_zone(0, 1000, true), Ok(()));

    let mut h1 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    t2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    assert_eq!(t2.update_energy(0, 42), Ok(42));
    let mut h3 = DeterministicHasher::new();
    t2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
