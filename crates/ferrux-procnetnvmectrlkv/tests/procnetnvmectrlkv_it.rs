use ferrux_procnetnvmectrlkv::{
    NvmeCtrlKvEntry, count_by_ctrl_id, count_by_nsid, count_by_state, find_by_ctrl_id,
    find_by_nsid, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
Ctrl  Nsid  Deletes  Lists  Exists  State
nvme0  1  120  45  890  live

nvme0  2  10  80  30  readonly
nvme1  1  200  15  1000  live
";

    let empty = NvmeCtrlKvEntry {
        ctrl_id: "",
        nsid: 0,
        deletes: 0,
        lists: 0,
        exists: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_ctrl_id(slice, "nvme0").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.deletes, 120);
    assert_eq!(e0.lists, 45);
    assert_eq!(e0.exists, 890);
    assert_eq!(e0.state, "live");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.deletes, 10);
    assert_eq!(e_ns.lists, 80);
    assert_eq!(e_ns.exists, 30);

    let e_st = find_by_state(slice, "readonly").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);

    assert_eq!(count_by_ctrl_id(slice, "nvme0"), 2);
    assert_eq!(count_by_ctrl_id(slice, "nvme1"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "live"), 2);
    assert_eq!(count_by_state(slice, "readonly"), 1);
    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "offline").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("Ctrl  Nsid  Deletes  Lists  Exists  State"),
        Ok(None)
    );
    assert_eq!(parse_line("nvme0 1 10 20 30"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 10 20 30 live extra"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 bad 10 20 30 live"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 -1 20 30 live"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 10 bad 30 live"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 10 20 bad live"), Err(Errno::Einval));

    let table = "\
nvme0 1 10 20 30 live
nvme1 2 40 50 60 readonly
";
    let empty = NvmeCtrlKvEntry {
        ctrl_id: "",
        nsid: 0,
        deletes: 0,
        lists: 0,
        exists: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
