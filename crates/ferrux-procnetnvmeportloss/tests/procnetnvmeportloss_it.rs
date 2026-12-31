use ferrux_procnetnvmeportloss::{
    NvmePortLossEntry, count_by_ctrl_loss_tmo, count_by_port_id, count_by_state,
    find_by_ctrl_loss_tmo, find_by_port_id, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

const EMPTY_ENTRY: NvmePortLossEntry<'static> = NvmePortLossEntry {
    port_id: 0,
    ctrl_loss_tmo: 0,
    reconnect_delay: 0,
    max_reconnects: 0,
    active_ctrls: 0,
    state: "",
};

#[test]
fn nvmeportloss_parse_lookup_and_count() -> Result<(), Errno> {
    let table = "\
Port  LossTmo  ReconnDelay  MaxReconn  ActiveCtrls  State
1     -1   10  60   4  active
2     600  5   120  2  draining

3     -1   15  30   6  active
";

    let mut entries = [EMPTY_ENTRY; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;

    let by_port = find_by_port_id(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(by_port.ctrl_loss_tmo, 600);
    assert_eq!(by_port.reconnect_delay, 5);
    assert_eq!(by_port.max_reconnects, 120);
    assert_eq!(by_port.active_ctrls, 2);
    assert_eq!(by_port.state, "draining");

    let by_loss = find_by_ctrl_loss_tmo(slice, -1).ok_or(Errno::Einval)?;
    assert_eq!(by_loss.port_id, 1);
    assert_eq!(by_loss.active_ctrls, 4);

    let by_state = find_by_state(slice, "active").ok_or(Errno::Einval)?;
    assert_eq!(by_state.port_id, 1);

    assert!(find_by_port_id(slice, 99).is_none());
    assert!(find_by_ctrl_loss_tmo(slice, 123).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    assert_eq!(count_by_port_id(slice, 3), 1);
    assert_eq!(count_by_ctrl_loss_tmo(slice, -1), 2);
    assert_eq!(count_by_state(slice, "active"), 2);

    Ok(())
}

#[test]
fn nvmeportloss_rejections() {
    assert_eq!(parse_line(""), Ok(None));
    assert_eq!(
        parse_line("  Port  LossTmo  ReconnDelay  MaxReconn  ActiveCtrls  State  "),
        Ok(None)
    );
    assert_eq!(parse_line("1 -1 10 60 4"), Err(Errno::Einval));
    assert_eq!(
        parse_line("1 -1 10 60 4 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("70000 -1 10 60 4 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 abc 10 60 4 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 -1 -2 60 4 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 -1 10 -3 4 active"), Err(Errno::Einval));
    assert_eq!(parse_line("1 -1 10 60 -4 active"), Err(Errno::Einval));

    let table = "1 -1 10 60 4 active\n2 600 5 120 2 draining\n";
    let mut small = [EMPTY_ENTRY; 1];
    assert_eq!(parse_table(table, &mut small), Err(Errno::Enomem));
}
