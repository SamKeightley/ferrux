use ferrux_mfd::{MAX_CELL_NAME_LEN, MfdCellTable, MfdResource, MfdResourceKind};
use ferrux_types::Errno;

#[test]
fn resource_bounds_and_overflow_validation() {
    let mem = MfdResource::new(MfdResourceKind::Mem, 0x1000, 0x1FFF, 0);
    assert!(mem.is_ok());
    assert_eq!(mem.and_then(|r| r.size()), Ok(0x1000));

    // Inverted range rejected.
    assert_eq!(
        MfdResource::new(MfdResourceKind::Io, 0x20, 0x10, 0),
        Err(Errno::Einval)
    );

    // Full u64 span overflows inclusive size (end - start + 1).
    assert_eq!(
        MfdResource::new(MfdResourceKind::Mem, 0, u64::MAX, 0),
        Err(Errno::Einval)
    );
}

#[test]
fn cell_registration_validation_and_overlap_detection() {
    let mut table: MfdCellTable<2> = MfdCellTable::new();

    // Invalid names rejected.
    assert_eq!(table.register(1, b"", true, &[]), Err(Errno::Einval));
    assert_eq!(table.register(1, b"bad name", true, &[]), Err(Errno::Einval));
    let long_name = [b'a'; MAX_CELL_NAME_LEN + 1];
    assert_eq!(table.register(1, &long_name, true, &[]), Err(Errno::Einval));

    // Intra-cell Mem overlap rejected with EBUSY.
    let self_overlap = [
        MfdResource {
            kind: MfdResourceKind::Mem,
            start: 0x1000,
            end: 0x1FFF,
            flags: 0,
        },
        MfdResource {
            kind: MfdResourceKind::Mem,
            start: 0x1800,
            end: 0x27FF,
            flags: 0,
        },
    ];
    assert_eq!(
        table.register(1, b"pmic-bad", true, &self_overlap),
        Err(Errno::Ebusy)
    );

    // Valid cell 1 with Mem + Irq + Io.
    let cell1_res = [
        MfdResource {
            kind: MfdResourceKind::Mem,
            start: 0x1000,
            end: 0x1FFF,
            flags: 0x1,
        },
        MfdResource {
            kind: MfdResourceKind::Irq,
            start: 12,
            end: 12,
            flags: 0,
        },
        MfdResource {
            kind: MfdResourceKind::Io,
            start: 0x3F8,
            end: 0x3FF,
            flags: 0,
        },
    ];
    assert_eq!(table.register(1, b"pmic-core", true, &cell1_res), Ok(()));
    assert_eq!(table.len(), 1);
    assert_eq!(table.get(1).map(|c| c.name_str()), Some("pmic-core"));

    // Duplicate ID rejected with EEXIST.
    assert_eq!(table.register(1, b"dup", true, &[]), Err(Errno::Eexist));

    // Cross-cell Mem overlap rejected with EBUSY, while shared IRQ is allowed.
    let cross_mem = [MfdResource {
        kind: MfdResourceKind::Mem,
        start: 0x1FFF,
        end: 0x2000,
        flags: 0,
    }];
    assert_eq!(
        table.register(2, b"overlap-mem", true, &cross_mem),
        Err(Errno::Ebusy)
    );

    let cross_io = [MfdResource {
        kind: MfdResourceKind::Io,
        start: 0x3F8,
        end: 0x3F8,
        flags: 0,
    }];
    assert_eq!(
        table.register(2, b"overlap-io", true, &cross_io),
        Err(Errno::Ebusy)
    );

    let cell2_res = [
        MfdResource {
            kind: MfdResourceKind::Mem,
            start: 0x2000,
            end: 0x2FFF,
            flags: 0,
        },
        MfdResource {
            kind: MfdResourceKind::Irq,
            start: 12,
            end: 12,
            flags: 0,
        },
    ];
    assert_eq!(table.register(2, b"rtc", false, &cell2_res), Ok(()));

    // Full table rejected with ENOSPC.
    assert_eq!(table.register(3, b"extra", true, &[]), Err(Errno::Enospc));
}

#[test]
fn enable_disable_remove_and_hash_state() {
    let mut t1: MfdCellTable<2> = MfdCellTable::new();
    let mut t2: MfdCellTable<2> = MfdCellTable::new();

    let res = [MfdResource {
        kind: MfdResourceKind::Dma,
        start: 2,
        end: 2,
        flags: 0,
    }];

    for t in [&mut t1, &mut t2] {
        let _ = t.register(10, b"audio", true, &res);
    }
    assert_eq!(t1.state_hash(), t2.state_hash());

    assert_eq!(t2.set_enabled(10, false), Ok(()));
    assert_eq!(t2.get(10).map(|c| c.enabled()), Some(false));
    assert_ne!(t1.state_hash(), t2.state_hash());

    assert_eq!(t2.set_enabled(99, true), Err(Errno::Enoent));
    assert!(t2.remove(10).is_ok());
    assert!(t2.is_empty());
    assert_eq!(t2.remove(10), Err(Errno::Enoent));
}
