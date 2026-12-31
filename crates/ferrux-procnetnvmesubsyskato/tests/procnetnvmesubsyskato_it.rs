use ferrux_procnetnvmesubsyskato::{
    NvmeSubsysKatoEntry, count_by_kato_ms, count_by_state, count_by_subnqn, find_by_kato_ms,
    find_by_state, find_by_subnqn, parse_line, parse_table,
};
use ferrux_types::Errno;

const EMPTY_ENTRY: NvmeSubsysKatoEntry<'static> = NvmeSubsysKatoEntry {
    subnqn: "",
    kato_ms: 0,
    ctrl_loss_tmo: 0,
    reconnect_delay: 0,
    max_reconnects: 0,
    state: "",
};

#[test]
fn nvmesubsyskato_parse_lookup_and_count() -> Result<(), Errno> {
    let table = "\
SubNQN  KatoMs  LossTmo  ReconnDelay  MaxReconn  State
nqn.2014-08.org.nvmexpress:sub0  120000  -1   10  60   active
nqn.2014-08.org.nvmexpress:sub1  60000   600  5   120  override

nqn.2014-08.org.nvmexpress:sub2  120000  300  15  30   active
";

    let mut entries = [EMPTY_ENTRY; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;

    let by_sub = find_by_subnqn(slice, "nqn.2014-08.org.nvmexpress:sub0").ok_or(Errno::Einval)?;
    assert_eq!(by_sub.kato_ms, 120000);
    assert_eq!(by_sub.ctrl_loss_tmo, -1);
    assert_eq!(by_sub.reconnect_delay, 10);
    assert_eq!(by_sub.max_reconnects, 60);
    assert_eq!(by_sub.state, "active");

    let by_kato = find_by_kato_ms(slice, 60000).ok_or(Errno::Einval)?;
    assert_eq!(by_kato.subnqn, "nqn.2014-08.org.nvmexpress:sub1");
    assert_eq!(by_kato.ctrl_loss_tmo, 600);

    let by_state = find_by_state(slice, "override").ok_or(Errno::Einval)?;
    assert_eq!(by_state.max_reconnects, 120);

    assert!(find_by_subnqn(slice, "nqn.none").is_none());
    assert!(find_by_kato_ms(slice, 999).is_none());
    assert!(find_by_state(slice, "disabled").is_none());

    assert_eq!(count_by_subnqn(slice, "nqn.2014-08.org.nvmexpress:sub2"), 1);
    assert_eq!(count_by_kato_ms(slice, 120000), 2);
    assert_eq!(count_by_state(slice, "active"), 2);

    Ok(())
}

#[test]
fn nvmesubsyskato_rejections() {
    assert_eq!(parse_line(""), Ok(None));
    assert_eq!(
        parse_line("  SubNQN  KatoMs  LossTmo  ReconnDelay  MaxReconn  State  "),
        Ok(None)
    );
    assert_eq!(parse_line("sub0 120000 -1 10 60"), Err(Errno::Einval));
    assert_eq!(
        parse_line("sub0 120000 -1 10 60 active extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("sub0 -5 -1 10 60 active"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 120000 abc 10 60 active"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 120000 -1 -2 60 active"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 120000 -1 10 -3 active"), Err(Errno::Einval));

    let table = "sub0 120000 -1 10 60 active\nsub1 60000 600 5 120 override\n";
    let mut small = [EMPTY_ENTRY; 1];
    assert_eq!(parse_table(table, &mut small), Err(Errno::Enomem));
}
