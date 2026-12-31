use ferrux_procnetnvmectrlzns::{
    NvmeCtrlZnsEntry, count_by_ctrl_id, count_by_nsid, count_by_state, find_by_ctrl_id,
    find_by_nsid, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
Ctrl  Nsid  Zone  Resets  Finishes  State
nvme0  1  0  12  4  open

nvme0  1  1  3  3  full
nvme1  2  5  0  9  closed
";

    let empty = NvmeCtrlZnsEntry {
        ctrl_id: "",
        nsid: 0,
        zone_id: 0,
        resets: 0,
        finishes: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_ctrl_id(slice, "nvme0").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.zone_id, 0);
    assert_eq!(e0.resets, 12);
    assert_eq!(e0.finishes, 4);
    assert_eq!(e0.state, "open");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.ctrl_id, "nvme1");
    assert_eq!(e_ns.zone_id, 5);
    assert_eq!(e_ns.finishes, 9);

    let e_st = find_by_state(slice, "full").ok_or(Errno::Einval)?;
    assert_eq!(e_st.zone_id, 1);
    assert_eq!(e_st.resets, 3);

    assert_eq!(count_by_ctrl_id(slice, "nvme0"), 2);
    assert_eq!(count_by_ctrl_id(slice, "nvme1"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "open"), 1);
    assert_eq!(count_by_state(slice, "full"), 1);
    assert_eq!(count_by_state(slice, "closed"), 1);
    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "empty").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("Ctrl  Nsid  Zone  Resets  Finishes  State"),
        Ok(None)
    );
    assert_eq!(parse_line("nvme0 1 0 12 4"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 1 0 12 4 open extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("nvme0 bad 0 12 4 open"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 -1 12 4 open"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 0 bad 4 open"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 0 12 bad open"), Err(Errno::Einval));

    let table = "\
nvme0 1 0 12 4 open
nvme1 2 5 0 9 closed
";
    let empty = NvmeCtrlZnsEntry {
        ctrl_id: "",
        nsid: 0,
        zone_id: 0,
        resets: 0,
        finishes: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
