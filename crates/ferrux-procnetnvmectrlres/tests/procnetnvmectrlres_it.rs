use ferrux_procnetnvmectrlres::{
    NvmeCtrlResEntry, count_by_ctrl_id, count_by_nsid, count_by_pr_action, find_by_ctrl_id,
    find_by_nsid, find_by_pr_action, parse_line, parse_table,
};
use ferrux_types::Errno;

#[test]
fn parses_table_and_supports_lookups() -> Result<(), Errno> {
    let table = "\
Ctrl  Nsid  RKey  Action  Status  State
nvme0  1  0x0000deadbeef  register  0x0000  ok

nvme0  2  0X1234  acquire  0x0018  conflict
nvme1  1  42  register  0  ok
";

    let empty = NvmeCtrlResEntry {
        ctrl_id: "",
        nsid: 0,
        rkey: 0,
        pr_action: "",
        status_code: 0,
        state: "",
    };
    let mut entries = [empty; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;
    let e0 = find_by_ctrl_id(slice, "nvme0").ok_or(Errno::Einval)?;
    assert_eq!(e0.nsid, 1);
    assert_eq!(e0.rkey, 0xdead_beef);
    assert_eq!(e0.pr_action, "register");
    assert_eq!(e0.status_code, 0);
    assert_eq!(e0.state, "ok");

    let e_ns = find_by_nsid(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(e_ns.rkey, 0x1234);
    assert_eq!(e_ns.pr_action, "acquire");
    assert_eq!(e_ns.status_code, 0x18);
    assert_eq!(e_ns.state, "conflict");

    let e_act = find_by_pr_action(slice, "register").ok_or(Errno::Einval)?;
    assert_eq!(e_act.ctrl_id, "nvme0");

    assert_eq!(count_by_ctrl_id(slice, "nvme0"), 2);
    assert_eq!(count_by_ctrl_id(slice, "nvme1"), 1);
    assert_eq!(count_by_nsid(slice, 1), 2);
    assert_eq!(count_by_pr_action(slice, "register"), 2);
    assert_eq!(count_by_pr_action(slice, "acquire"), 1);
    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_nsid(slice, 99).is_none());
    assert!(find_by_pr_action(slice, "preempt").is_none());

    Ok(())
}

#[test]
fn rejects_malformed_lines_and_small_buffers() -> Result<(), Errno> {
    assert_eq!(parse_line("   "), Ok(None));
    assert_eq!(
        parse_line("Ctrl  Nsid  RKey  Action  Status  State"),
        Ok(None)
    );
    assert_eq!(parse_line("nvme0 1 0x1 register 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 1 0x1 register 0 ok extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("nvme0 bad 0x1 register 0 ok"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 0xzz register 0 ok"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 1 42 register 0xzzzz ok"),
        Err(Errno::Einval)
    );

    let table = "\
nvme0 1 0x1 register 0 ok
nvme1 2 0x2 acquire 0x18 conflict
";
    let empty = NvmeCtrlResEntry {
        ctrl_id: "",
        nsid: 0,
        rkey: 0,
        pr_action: "",
        status_code: 0,
        state: "",
    };
    let mut one_slot = [empty; 1];
    assert_eq!(parse_table(table, &mut one_slot), Err(Errno::Enomem));

    Ok(())
}
