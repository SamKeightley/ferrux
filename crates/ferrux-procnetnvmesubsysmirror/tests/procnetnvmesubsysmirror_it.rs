use ferrux_procnetnvmesubsysmirror::{MAX_ENTRIES, parse_subsys_mirror_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_subsys_mirror_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_subsys_mirror_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2026-01.io.ferrux:subsys-a nqn.2026-01.io.ferrux:peer-a sync 1 active
nqn.2026-01.io.ferrux:subsys-b nqn.2026-01.io.ferrux:peer-b async 25 active
nqn.2026-01.io.ferrux:subsys-b nqn.2026-01.io.ferrux:peer-c semi 10 paused
";
    let table = parse_subsys_mirror_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(table.count_by_subnqn("nqn.2026-01.io.ferrux:subsys-a"), 1);
    assert_eq!(table.count_by_subnqn("nqn.2026-01.io.ferrux:subsys-b"), 2);
    assert_eq!(table.count_by_subnqn("nqn.2026-01.io.ferrux:missing"), 0);
    assert_eq!(table.count_by_sync_mode("sync"), 1);
    assert_eq!(table.count_by_sync_mode("async"), 1);
    assert_eq!(table.count_by_sync_mode("manual"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("paused"), 1);
    assert_eq!(table.count_by_state("degraded"), 0);

    let first_b = table.find_by_subnqn("nqn.2026-01.io.ferrux:subsys-b");
    assert_eq!(
        first_b.map(|e| e.peer_nqn),
        Some("nqn.2026-01.io.ferrux:peer-b")
    );
    assert_eq!(first_b.map(|e| e.sync_mode), Some("async"));
    assert_eq!(first_b.map(|e| e.lag_ms), Some(25));

    let first_semi = table.find_by_sync_mode("semi");
    assert_eq!(first_semi.map(|e| e.state), Some("paused"));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.2026-01.io.ferrux:subsys-a nqn.2026-01.io.ferrux:peer-a sync 1\n";
    assert_eq!(parse_subsys_mirror_table(too_few), Err(Errno::Einval));

    let too_many =
        "nqn.2026-01.io.ferrux:subsys-a nqn.2026-01.io.ferrux:peer-a sync 1 active extra\n";
    assert_eq!(parse_subsys_mirror_table(too_many), Err(Errno::Einval));

    let u64_overflow = "nqn.2026-01.io.ferrux:subsys-a nqn.2026-01.io.ferrux:peer-a sync 18446744073709551616 active\n";
    assert_eq!(parse_subsys_mirror_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("SubNQN  PeerNQN  SyncMode  LagMs  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!(
            "nqn.2026-01.io.ferrux:subsys-{i} nqn.2026-01.io.ferrux:peer-{i} sync {i} active\n"
        ));
    }
    let exact = parse_subsys_mirror_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str(
        "nqn.2026-01.io.ferrux:subsys-64 nqn.2026-01.io.ferrux:peer-64 sync 64 active\n",
    );
    assert_eq!(parse_subsys_mirror_table(&buf), Err(Errno::Eoverflow));
}
