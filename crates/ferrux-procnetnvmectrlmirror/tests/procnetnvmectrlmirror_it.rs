use ferrux_procnetnvmectrlmirror::{MAX_ENTRIES, parse_ctrl_mirror_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_ctrl_mirror_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_ctrl_mirror_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
0 nqn.2026-01.io.ferrux:peer-a sync 1 active
2 nqn.2026-01.io.ferrux:peer-b async 25 active
2 nqn.2026-01.io.ferrux:peer-c semi 10 paused
";
    let table = parse_ctrl_mirror_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(table.count_by_ctrl_id(0), 1);
    assert_eq!(table.count_by_ctrl_id(2), 2);
    assert_eq!(table.count_by_ctrl_id(77), 0);
    assert_eq!(table.count_by_sync_mode("sync"), 1);
    assert_eq!(table.count_by_sync_mode("async"), 1);
    assert_eq!(table.count_by_sync_mode("manual"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("degraded"), 0);

    let first_ctrl2 = table.find_by_ctrl_id(2);
    assert_eq!(
        first_ctrl2.map(|e| e.peer_nqn),
        Some("nqn.2026-01.io.ferrux:peer-b")
    );
    assert_eq!(first_ctrl2.map(|e| e.sync_mode), Some("async"));
    assert_eq!(first_ctrl2.map(|e| e.lag_ms), Some(25));

    let first_semi = table.find_by_sync_mode("semi");
    assert_eq!(first_semi.map(|e| e.state), Some("paused"));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "0 nqn.2026-01.io.ferrux:peer-a sync 1\n";
    assert_eq!(parse_ctrl_mirror_table(too_few), Err(Errno::Einval));

    let too_many = "0 nqn.2026-01.io.ferrux:peer-a sync 1 active extra\n";
    assert_eq!(parse_ctrl_mirror_table(too_many), Err(Errno::Einval));

    let ctrl_overflow = "65536 nqn.2026-01.io.ferrux:peer-a sync 1 active\n";
    assert_eq!(parse_ctrl_mirror_table(ctrl_overflow), Err(Errno::Einval));

    let u64_overflow = "0 nqn.2026-01.io.ferrux:peer-a sync 18446744073709551616 active\n";
    assert_eq!(parse_ctrl_mirror_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("Ctrl  PeerNQN  SyncMode  LagMs  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!(
            "{i} nqn.2026-01.io.ferrux:peer-{i} sync {i} active\n"
        ));
    }
    let exact = parse_ctrl_mirror_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("64 nqn.2026-01.io.ferrux:peer-64 sync 64 active\n");
    assert_eq!(parse_ctrl_mirror_table(&buf), Err(Errno::Eoverflow));
}
