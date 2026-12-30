use ferrux_types::Errno;
use ferrux_vme::{VmeAspace, VmeDwidth, VmeWindow, VmeWindowTable};

#[test]
fn aspace_limits_and_dwidth_alignment() {
    assert_eq!(VmeAspace::A16.max_addr(), 0xffff);
    assert_eq!(VmeAspace::A24.max_addr(), 0x00ff_ffff);
    assert_eq!(VmeAspace::A32.max_addr(), 0xffff_ffff);
    assert_eq!(VmeAspace::A64.max_addr(), u64::MAX);
    assert_eq!(VmeAspace::CrCsr.max_addr(), 0x00ff_ffff);

    // Zero size and misaligned addr/size rejected.
    assert_eq!(
        VmeWindow::new(0, 0, VmeAspace::A16, VmeDwidth::D8, true),
        Err(Errno::Einval)
    );
    assert_eq!(
        VmeWindow::new(2, 4, VmeAspace::A32, VmeDwidth::D32, true),
        Err(Errno::Einval)
    );
    assert_eq!(
        VmeWindow::new(0, 6, VmeAspace::A32, VmeDwidth::D64, true),
        Err(Errno::Einval)
    );

    // Exceeding aspace limit and u64 overflow rejected.
    assert_eq!(
        VmeWindow::new(0xfff0, 0x20, VmeAspace::A16, VmeDwidth::D16, true),
        Err(Errno::Erange)
    );
    assert_eq!(
        VmeWindow::new(u64::MAX - 7, 16, VmeAspace::A64, VmeDwidth::D64, true),
        Err(Errno::Erange)
    );

    // Exact end of A64 space fits cleanly.
    let Ok(win_end) = VmeWindow::new(u64::MAX - 7, 8, VmeAspace::A64, VmeDwidth::D64, true) else {
        panic!("expected valid A64 end window");
    };
    assert_eq!(win_end.last_addr(), Some(u64::MAX));
    assert_eq!(win_end.end(), None);
}

#[test]
fn window_table_overlap_duplicate_and_missing_errors() {
    let mut table: VmeWindowTable<3> = VmeWindowTable::new();
    let Ok(w1) = VmeWindow::new(0x1000, 0x1000, VmeAspace::A24, VmeDwidth::D32, true) else {
        panic!("expected valid window");
    };
    let Ok(w_overlap) = VmeWindow::new(0x1800, 0x1000, VmeAspace::A24, VmeDwidth::D32, true) else {
        panic!("expected valid window");
    };
    let Ok(w_disabled) = VmeWindow::new(0x1800, 0x1000, VmeAspace::A24, VmeDwidth::D32, false)
    else {
        panic!("expected valid window");
    };
    let Ok(w_other_aspace) = VmeWindow::new(0x1000, 0x1000, VmeAspace::A32, VmeDwidth::D32, true)
    else {
        panic!("expected valid window");
    };

    assert_eq!(table.insert(1, w1), Ok(()));
    assert_eq!(table.insert(1, w_other_aspace), Err(Errno::Eexist));
    assert_eq!(table.insert(2, w_overlap), Err(Errno::Ebusy));

    // Disabled overlapping window is allowed until enabled.
    assert_eq!(table.insert(2, w_disabled), Ok(()));
    assert_eq!(table.set_enabled(2, true), Err(Errno::Ebusy));

    // Same address in different address space does not overlap.
    assert_eq!(table.insert(3, w_other_aspace), Ok(()));

    assert_eq!(table.get(99), Err(Errno::Enoent));
    assert_eq!(table.remove(99), Err(Errno::Enoent));
    assert_eq!(table.remove(1), Ok(w1));
    assert_eq!(table.set_enabled(2, true), Ok(()));
}

#[test]
fn hash_state_is_order_independent_and_sensitive() {
    let mut t1: VmeWindowTable<4> = VmeWindowTable::new();
    let mut t2: VmeWindowTable<4> = VmeWindowTable::new();
    let Ok(wa) = VmeWindow::new(0x0000, 0x1000, VmeAspace::A16, VmeDwidth::D16, true) else {
        panic!("expected valid window");
    };
    let Ok(wb) = VmeWindow::new(0x2000, 0x1000, VmeAspace::A16, VmeDwidth::D16, true) else {
        panic!("expected valid window");
    };

    assert_eq!(t1.insert(2, wb), Ok(()));
    assert_eq!(t1.insert(1, wa), Ok(()));

    assert_eq!(t2.insert(1, wa), Ok(()));
    assert_eq!(t2.insert(2, wb), Ok(()));

    let h = t1.hash_state();
    assert_eq!(h, t2.hash_state());

    assert_eq!(t1.set_enabled(1, false), Ok(()));
    assert_ne!(h, t1.hash_state());
}
