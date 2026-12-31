use ferrux_opp::{OppEntry, OppTable};
use ferrux_types::{DeterministicHasher, Errno};

#[test]
fn sorted_insertion_and_lookups() {
    let mut table = OppTable::<4>::new();
    assert!(table.is_empty());
    assert_eq!(table.capacity(), 4);

    assert_eq!(table.add(OppEntry::new(1_800_000_000, 1_100_000)), Ok(()));
    assert_eq!(table.add(OppEntry::new(800_000_000, 850_000)), Ok(()));
    assert_eq!(table.add(OppEntry::new(1_200_000_000, 950_000)), Ok(()));
    assert_eq!(table.len(), 3);

    assert_eq!(
        table.find_exact(1_200_000_000).map(|e| e.voltage_uv),
        Some(950_000)
    );
    assert_eq!(table.find_exact(1_000_000_000), None);

    assert_eq!(
        table.find_ceil(1_000_000_000).map(|e| e.rate_hz),
        Some(1_200_000_000)
    );
    assert_eq!(
        table.find_ceil(800_000_000).map(|e| e.rate_hz),
        Some(800_000_000)
    );
    assert_eq!(table.find_ceil(2_000_000_000), None);

    assert_eq!(
        table.find_floor(1_500_000_000).map(|e| e.rate_hz),
        Some(1_200_000_000)
    );
    assert_eq!(
        table.find_floor(1_800_000_000).map(|e| e.rate_hz),
        Some(1_800_000_000)
    );
    assert_eq!(table.find_floor(500_000_000), None);
}

#[test]
fn duplicate_zero_and_full_table_errors() {
    let mut table = OppTable::<2>::new();
    assert_eq!(table.add(OppEntry::new(0, 900_000)), Err(Errno::Einval));
    assert_eq!(
        table.add(OppEntry::new(1_000_000_000, 0)),
        Err(Errno::Einval)
    );

    assert_eq!(table.add(OppEntry::new(1_000_000_000, 900_000)), Ok(()));
    assert_eq!(
        table.add(OppEntry::new(1_000_000_000, 950_000)),
        Err(Errno::Eexist)
    );
    assert_eq!(table.add(OppEntry::new(2_000_000_000, 1_100_000)), Ok(()));
    assert_eq!(
        table.add(OppEntry::new(3_000_000_000, 1_200_000)),
        Err(Errno::Enospc)
    );
}

#[test]
fn disable_and_remove_respect_enabled_and_enoent() {
    let mut table = OppTable::<4>::new();
    assert_eq!(table.add(OppEntry::new(800_000_000, 850_000)), Ok(()));
    assert_eq!(table.add(OppEntry::new(1_200_000_000, 950_000)), Ok(()));
    assert_eq!(table.add(OppEntry::new(1_800_000_000, 1_100_000)), Ok(()));

    assert_eq!(table.set_enabled(1_200_000_000, false), Ok(()));
    assert_eq!(table.find_exact(1_200_000_000), None);
    assert_eq!(
        table.find_ceil(1_000_000_000).map(|e| e.rate_hz),
        Some(1_800_000_000)
    );
    assert_eq!(
        table.find_floor(1_500_000_000).map(|e| e.rate_hz),
        Some(800_000_000)
    );

    assert_eq!(table.set_enabled(999, true), Err(Errno::Enoent));
    assert_eq!(table.remove(999), Err(Errno::Enoent));

    let removed = table.remove(1_200_000_000);
    assert_eq!(removed.map(|e| e.rate_hz), Ok(1_200_000_000));
    assert_eq!(table.len(), 2);
    assert_eq!(table.remove(1_200_000_000), Err(Errno::Enoent));
}

#[test]
fn hash_state_is_deterministic_regardless_of_insertion_order() {
    let mut t1 = OppTable::<4>::new();
    let mut t2 = OppTable::<4>::new();

    assert_eq!(t1.add(OppEntry::new(1_200_000_000, 950_000)), Ok(()));
    assert_eq!(t1.add(OppEntry::new(800_000_000, 850_000)), Ok(()));

    assert_eq!(t2.add(OppEntry::new(800_000_000, 850_000)), Ok(()));
    assert_eq!(t2.add(OppEntry::new(1_200_000_000, 950_000)), Ok(()));

    let mut h1 = DeterministicHasher::new();
    t1.hash_state(&mut h1);
    let mut h2 = DeterministicHasher::new();
    t2.hash_state(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    assert_eq!(t2.set_enabled(800_000_000, false), Ok(()));
    let mut h3 = DeterministicHasher::new();
    t2.hash_state(&mut h3);
    assert_ne!(h1.finish(), h3.finish());
}
