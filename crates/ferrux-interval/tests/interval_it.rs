use ferrux_interval::{IntervalSet, Range};
use ferrux_types::Errno;

#[test]
fn range_helpers() {
    let a = Range { start: 10, end: 20 };
    let b = Range { start: 15, end: 25 };
    let c = Range { start: 20, end: 30 };

    assert_eq!(a.len(), 10);
    assert!(a.contains(10));
    assert!(!a.contains(20));
    assert!(a.overlaps(&b));
    assert!(!a.overlaps(&c));
}

#[test]
fn insert_coalesces_adjacent_and_bridges_multiple_ranges() {
    let mut set = IntervalSet::<4>::new();
    assert!(set.is_empty());

    assert_eq!(set.insert(10, 20), Ok(()));
    assert_eq!(set.insert(30, 40), Ok(()));
    assert_eq!(set.insert(50, 60), Ok(()));
    assert_eq!(set.len(), 3);

    // Adjacent right merge.
    assert_eq!(set.insert(20, 25), Ok(()));
    assert_eq!(set.len(), 3);
    assert_eq!(set.ranges(), &[
        Range { start: 10, end: 25 },
        Range { start: 30, end: 40 },
        Range { start: 50, end: 60 },
    ]);

    // Bridge all three ranges into one.
    assert_eq!(set.insert(24, 52), Ok(()));
    assert_eq!(set.len(), 1);
    assert_eq!(set.total_covered(), 50);
    assert_eq!(set.ranges(), &[Range { start: 10, end: 60 }]);
    assert!(set.contains(10));
    assert!(set.contains(59));
    assert!(!set.contains(60));
}

#[test]
fn remove_trims_splits_and_enforces_oom_atomicity() {
    let mut set = IntervalSet::<2>::new();
    assert_eq!(set.insert(0, 100), Ok(()));

    // Split into [0, 30) and [60, 100).
    assert_eq!(set.remove(30, 60), Ok(()));
    assert_eq!(set.len(), 2);
    assert_eq!(set.ranges(), &[
        Range { start: 0, end: 30 },
        Range { start: 60, end: 100 },
    ]);

    // Further split exceeds capacity N = 2; must fail atomically without modifying set.
    let before = *set.ranges().first().unwrap_or(&Range::default());
    assert_eq!(set.remove(5, 10), Err(Errno::Enomem));
    assert_eq!(set.len(), 2);
    assert_eq!(set.ranges().first().copied(), Some(before));

    // Inserting another disjoint range also fails atomically.
    assert_eq!(set.insert(200, 210), Err(Errno::Enomem));
    assert_eq!(set.len(), 2);

    // Invalid ranges rejected.
    assert_eq!(set.insert(10, 10), Err(Errno::Einval));
    assert_eq!(set.insert(20, 10), Err(Errno::Einval));
    assert_eq!(set.remove(10, 10), Err(Errno::Einval));
}

#[test]
fn find_gap_with_alignment_and_clear() {
    let mut set = IntervalSet::<4>::new();
    assert_eq!(set.insert(0, 5), Ok(()));
    assert_eq!(set.insert(16, 40), Ok(()));

    // Gap between 5 and 16: aligned to 8 starts at 8, length 8 fits [8, 16).
    assert_eq!(set.find_gap(8, 8, 100), Some(8));
    // Length 9 does not fit before 16, so moves past 40 to aligned 48.
    assert_eq!(set.find_gap(9, 16, 100), Some(48));
    // Limit too small.
    assert_eq!(set.find_gap(9, 16, 56), None);
    // Invalid alignment or zero length.
    assert_eq!(set.find_gap(0, 8, 100), None);
    assert_eq!(set.find_gap(8, 3, 100), None);

    set.clear();
    assert!(set.is_empty());
    assert_eq!(set.total_covered(), 0);
}