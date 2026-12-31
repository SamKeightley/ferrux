use ferrux_procnetnvmehostkato::{
    NvmeHostKatoEntry, count_by_ctrl_id, count_by_hostnqn, count_by_state, find_by_ctrl_id,
    find_by_hostnqn, find_by_state, parse_line, parse_table,
};
use ferrux_types::Errno;

const EMPTY_ENTRY: NvmeHostKatoEntry<'static> = NvmeHostKatoEntry {
    hostnqn: "",
    ctrl_id: "",
    kato_ms: 0,
    last_ka_ms: 0,
    missed_cnt: 0,
    state: "",
};

#[test]
fn nvmehostkato_parse_lookup_and_count() -> Result<(), Errno> {
    let table = "\
HostNQN  Ctrl  KatoMs  LastKaMs  Missed  State
nqn.2014-08.org.nvmexpress:host0  nvme0  120000  4500   0  alive
nqn.2014-08.org.nvmexpress:host1  nvme1  60000   58000  2  degraded

nqn.2014-08.org.nvmexpress:host0  nvme2  120000  9000   0  alive
";

    let mut entries = [EMPTY_ENTRY; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;

    let by_ctrl = find_by_ctrl_id(slice, "nvme1").ok_or(Errno::Einval)?;
    assert_eq!(by_ctrl.hostnqn, "nqn.2014-08.org.nvmexpress:host1");
    assert_eq!(by_ctrl.kato_ms, 60000);
    assert_eq!(by_ctrl.last_ka_ms, 58000);
    assert_eq!(by_ctrl.missed_cnt, 2);
    assert_eq!(by_ctrl.state, "degraded");

    let by_host = find_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:host0").ok_or(Errno::Einval)?;
    assert_eq!(by_host.ctrl_id, "nvme0");
    assert_eq!(by_host.kato_ms, 120000);

    let by_state = find_by_state(slice, "alive").ok_or(Errno::Einval)?;
    assert_eq!(by_state.ctrl_id, "nvme0");

    assert!(find_by_hostnqn(slice, "nqn.none").is_none());
    assert!(find_by_ctrl_id(slice, "nvme9").is_none());
    assert!(find_by_state(slice, "expired").is_none());

    assert_eq!(count_by_hostnqn(slice, "nqn.2014-08.org.nvmexpress:host0"), 2);
    assert_eq!(count_by_ctrl_id(slice, "nvme2"), 1);
    assert_eq!(count_by_state(slice, "alive"), 2);

    Ok(())
}

#[test]
fn nvmehostkato_rejections() {
    assert_eq!(parse_line(""), Ok(None));
    assert_eq!(
        parse_line("  HostNQN  Ctrl  KatoMs  LastKaMs  Missed  State  "),
        Ok(None)
    );
    assert_eq!(
        parse_line("host0 nvme0 120000 4500 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("host0 nvme0 120000 4500 0 alive extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("host0 nvme0 -1 4500 0 alive"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("host0 nvme0 120000 abc 0 alive"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("host0 nvme0 120000 4500 70000 alive"),
        Err(Errno::Einval)
    );

    let table = "host0 nvme0 120000 4500 0 alive\nhost1 nvme1 60000 58000 2 degraded\n";
    let mut small = [EMPTY_ENTRY; 1];
    assert_eq!(parse_table(table, &mut small), Err(Errno::Enomem));
}
