#![forbid(unsafe_code)]

use ferrux_dm::{DevId, DmDevice, DmTarget, MapOutcome, StripeLeg, TargetKind};
use ferrux_types::Errno;

#[test]
fn linear_and_striped_mapping() -> Result<(), Errno> {
    let mut dm = DmDevice::<8>::new(1);
    let striped_kind = TargetKind::striped(
        &[
            StripeLeg {
                dev: DevId(10),
                start_sector: 100,
            },
            StripeLeg {
                dev: DevId(11),
                start_sector: 200,
            },
        ],
        4,
    )?;

    dm.load_table(&[
        DmTarget {
            start: 0,
            len: 8,
            kind: TargetKind::Linear {
                dev: DevId(1),
                start_sector: 50,
            },
        },
        DmTarget {
            start: 8,
            len: 16,
            kind: striped_kind,
        },
    ])?;

    // Active table is still absent until resume.
    assert_eq!(dm.map_sector(0), Err(Errno::Enxio));
    assert!(dm.resume()?);

    // Linear region [0, 8) -> dev 1 starting at sector 50.
    assert_eq!(
        dm.map_sector(0)?,
        MapOutcome::Mapped {
            dev: DevId(1),
            physical_sector: 50
        }
    );
    assert_eq!(
        dm.map_sector(7)?,
        MapOutcome::Mapped {
            dev: DevId(1),
            physical_sector: 57
        }
    );

    // Striped region [8, 24), chunk = 4 across dev 10 (@100) and dev 11 (@200).
    // rel 0..4  -> dev 10 @ 100..104
    // rel 4..8  -> dev 11 @ 200..204
    // rel 8..12 -> dev 10 @ 104..108
    // rel 12..16 -> dev 11 @ 204..208
    assert_eq!(
        dm.map_sector(8)?,
        MapOutcome::Mapped {
            dev: DevId(10),
            physical_sector: 100
        }
    );
    assert_eq!(
        dm.map_sector(12)?,
        MapOutcome::Mapped {
            dev: DevId(11),
            physical_sector: 200
        }
    );
    assert_eq!(
        dm.map_sector(17)?,
        MapOutcome::Mapped {
            dev: DevId(10),
            physical_sector: 105
        }
    );
    assert_eq!(
        dm.map_sector(23)?,
        MapOutcome::Mapped {
            dev: DevId(11),
            physical_sector: 207
        }
    );
    assert_eq!(dm.map_sector(24), Err(Errno::Enxio));

    Ok(())
}

#[test]
fn overlapping_and_non_contiguous_ranges_rejected() -> Result<(), Errno> {
    let mut dm = DmDevice::<4>::new(2);

    // Empty table rejected.
    assert_eq!(dm.load_table(&[]), Err(Errno::Einval));

    // Non-zero start rejected.
    assert_eq!(
        dm.load_table(&[DmTarget {
            start: 4,
            len: 4,
            kind: TargetKind::Zero
        }]),
        Err(Errno::Einval)
    );

    // Overlapping range rejected.
    assert_eq!(
        dm.load_table(&[
            DmTarget {
                start: 0,
                len: 10,
                kind: TargetKind::Zero
            },
            DmTarget {
                start: 8,
                len: 4,
                kind: TargetKind::Error
            },
        ]),
        Err(Errno::Einval)
    );

    // Gap rejected.
    assert_eq!(
        dm.load_table(&[
            DmTarget {
                start: 0,
                len: 4,
                kind: TargetKind::Zero
            },
            DmTarget {
                start: 6,
                len: 4,
                kind: TargetKind::Error
            },
        ]),
        Err(Errno::Einval)
    );

    // Zero-length target rejected.
    assert_eq!(
        dm.load_table(&[DmTarget {
            start: 0,
            len: 0,
            kind: TargetKind::Zero
        }]),
        Err(Errno::Einval)
    );

    // Invalid striped parameters rejected.
    assert_eq!(TargetKind::striped(&[], 4), Err(Errno::Einval));
    assert_eq!(
        TargetKind::striped(
            &[StripeLeg {
                dev: DevId(1),
                start_sector: 0
            }],
            0
        ),
        Err(Errno::Einval)
    );

    Ok(())
}

#[test]
fn suspend_resume_atomic_table_swap_and_zero_error_targets() -> Result<(), Errno> {
    let mut dm = DmDevice::<4>::new(3);
    dm.load_table(&[
        DmTarget {
            start: 0,
            len: 4,
            kind: TargetKind::Zero,
        },
        DmTarget {
            start: 4,
            len: 4,
            kind: TargetKind::Error,
        },
    ])?;
    assert!(dm.resume()?);
    assert_eq!(dm.map_sector(1)?, MapOutcome::Zero);
    assert_eq!(dm.map_sector(5)?, MapOutcome::Error);

    // Stage a replacement table; active table remains unchanged until resume.
    dm.load_table(&[DmTarget {
        start: 0,
        len: 8,
        kind: TargetKind::Linear {
            dev: DevId(99),
            start_sector: 1000,
        },
    }])?;
    assert_eq!(dm.map_sector(1)?, MapOutcome::Zero);

    // Suspend blocks map_sector with EAGAIN.
    dm.suspend()?;
    assert!(dm.is_suspended());
    assert_eq!(dm.map_sector(1), Err(Errno::Eagain));

    // Resume swaps inactive into active atomically.
    assert!(dm.resume()?);
    assert!(!dm.is_suspended());
    assert!(dm.inactive_table().is_none());
    assert_eq!(
        dm.map_sector(1)?,
        MapOutcome::Mapped {
            dev: DevId(99),
            physical_sector: 1001
        }
    );

    // Second resume without a staged table returns false.
    assert!(!dm.resume()?);
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let build = |start_sector: u64| -> Result<u64, Errno> {
        let mut dm = DmDevice::<4>::new(7);
        dm.load_table(&[
            DmTarget {
                start: 0,
                len: 8,
                kind: TargetKind::Linear {
                    dev: DevId(5),
                    start_sector,
                },
            },
            DmTarget {
                start: 8,
                len: 4,
                kind: TargetKind::Zero,
            },
        ])?;
        let _ = dm.resume()?;
        Ok(dm.hash_state())
    };

    let h1 = build(100)?;
    let h2 = build(100)?;
    let h3 = build(101)?;
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    Ok(())
}
