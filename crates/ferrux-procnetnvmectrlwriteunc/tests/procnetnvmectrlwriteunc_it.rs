use ferrux_procnetnvmectrlwriteunc::{
    NvmeCtrlWriteUncEntry, count_by_ctrl_id, count_by_nsid, count_by_state, find_by_ctrl_id,
    find_by_nsid, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
Ctrl  Nsid  WriteUncOps  PoisonedBlocks  Errors  State
nvme0  1  12  96  0  enabled

nvme0  2  48  384  3  degraded
nvme1  1  4  32  0  enabled
";

    let empty = NvmeCtrlWriteUncEntry {
        ctrl_id: "",
        nsid: 0,
        write_unc_ops: 0,
        poisoned_blocks: 0,
        errors: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_ctrl_id(slice, "nvme0").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.write_unc_ops, 12);
    assert_eq!(e0.poisoned_blocks, 96);
    assert_eq!(e0.errors, 0);
    assert_eq!(e0.state, "enabled");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.ctrl_id, "nvme0");
    assert_eq!(e_ns.poisoned_blocks, 384);

    let e_st = find_by_state(slice, "degraded").ok_or(Errno::Einval)?;
    assert_eq!(e_st.nsid, 2);
    assert_eq!(e_st.errors, 3);

    assert_eq!(count_by_ctrl_id(slice, "nvme0"), 2);
    assert_eq!(count_by_ctrl_id(slice, "nvme1"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_state(slice, "enabled"), 2);
    assert_eq!(count_by_state(slice, "degraded"), 1);
    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("Ctrl  Nsid  WriteUncOps  PoisonedBlocks  Errors  State"),
        Ok(None)
    );
    assert_eq!(parse_line("nvme0 1 10 80 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 1 10 80 0 enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("nvme0 -1 10 80 0 enabled"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 bad 80 0 enabled"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 10 bad 0 enabled"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 10 80 bad enabled"), Err(Errno::Einval));

    let table = "\
nvme0 1 10 80 0 enabled
nvme1 2 20 160 2 degraded
";
    let empty = NvmeCtrlWriteUncEntry {
        ctrl_id: "",
        nsid: 0,
        write_unc_ops: 0,
        poisoned_blocks: 0,
        errors: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
