use ferrux_procnetnvmectrlkato::{
    NvmeCtrlKatoEntry, count_by_ctrl_id, count_by_port_id, count_by_state, find_by_ctrl_id,
    find_by_port_id, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

const EMPTY_ENTRY: NvmeCtrlKatoEntry<'static> = NvmeCtrlKatoEntry {
    ctrl_id: "",
    port_id: 0,
    kato_ms: 0,
    idle_ms: 0,
    ka_sent: 0,
    state: "",
};

#[test]
fn nvmectrlkato_parse_lookup_and_count() -> Result<(), Errno> {
    let table = "\
Ctrl  Port  KatoMs  IdleMs  KaSent  State
nvme0  1  120000  3200   14  active
nvme1  2  60000   49000  31  idle

nvme2  1  120000  1100   8   active
";

    let mut entries = [EMPTY_ENTRY; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;

    let by_ctrl = find_by_ctrl_id(slice, "nvme1").ok_or(Errno::Einval)?;
    assert_eq!(by_ctrl.port_id, 2);
    assert_eq!(by_ctrl.kato_ms, 60000);
    assert_eq!(by_ctrl.idle_ms, 49000);
    assert_eq!(by_ctrl.ka_sent, 31);
    assert_eq!(by_ctrl.state, "idle");

    let by_port = find_by_port_id(slice, 1).ok_or(Errno::Einval)?;
    assert_eq!(by_port.ctrl_id, "nvme0");
    assert_eq!(by_port.ka_sent, 14);

    let by_state = find_by_state(slice, "active").ok_or(Errno::Einval)?;
    assert_eq!(by_state.ctrl_id, "nvme0");

    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_port_id(slice, 99).is_none());
    assert!(find_by_state(slice, "timeout").is_none());

    assert_eq!(count_by_ctrl_id(slice, "nvme2"), 1);
    assert_eq!(count_by_port_id(slice, 1), 2);
    assert_eq!(count_by_state(slice, "active"), 2);

    Ok(())
}

#[test]
fn nvmectrlkato_rejections() {
    assert_eq!(parse_line(""), Ok(None));
    assert_eq!(
        parse_line("  Ctrl  Port  KatoMs  IdleMs  KaSent  State  "),
        Ok(None)
    );
    assert_eq!(parse_line("nvme0 1 120000 3200 14"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 1 120000 3200 14 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 70000 120000 3200 14 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 -1 3200 14 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 120000 abc 14 active"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 120000 3200 -5 active"),
        Err(Errno::Einval)
    );

    let table = "nvme0 1 120000 3200 14 active\nnvme1 2 60000 49000 31 idle\n";
    let mut small = [EMPTY_ENTRY; 1];
    assert_eq!(parse_table(table, &mut small), Err(Errno::Enomem));
}