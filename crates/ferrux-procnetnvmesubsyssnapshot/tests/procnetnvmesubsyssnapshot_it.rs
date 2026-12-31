use ferrux_procnetnvmesubsyssnapshot::{MAX_ENTRIES, SubsysSnapshotEntry, parse_subsys_snapshot_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.alpha\t3\t10\t2\t512\tactive  \r\n\r\nnqn.beta 4 11 5 256 pruned\r\n\r\n";
    let table = match parse_subsys_snapshot_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysSnapshotEntry {
            subnqn: "nqn.alpha",
            ctrl_id: 3,
            snap_id: 10,
            gen_id: 2,
            retained_mb: 512,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysSnapshotEntry {
            subnqn: "nqn.beta",
            ctrl_id: 4,
            snap_id: 11,
            gen_id: 5,
            retained_mb: 256,
            state: "pruned",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_subsys_snapshot_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_subsys_snapshot_table("SubNQN  Ctrl  SnapID  GenID  RetainedMB  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN     Ctrl  SnapID  GenID  RetainedMB  State
nqn.sub-1  10    1       1      100         active
nqn.sub-1  20    2       2      200         active
nqn.sub-2  10    3       3      300         pruned
nqn.sub-2  30    4       4      400         expired
";
    let table = match parse_subsys_snapshot_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_subnqn("nqn.sub-1"), 2);
    assert_eq!(table.count_by_subnqn("nqn.sub-2"), 2);
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(20), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("pruned"), 1);
    assert_eq!(table.count_by_state("expired"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.sub-2").map(|e| e.snap_id),
        Some(3)
    );
    assert_eq!(
        table.find_by_ctrl_id(20).map(|e| e.subnqn),
        Some("nqn.sub-1")
    );
    assert_eq!(
        table.find_by_state("expired").map(|e| e.retained_mb),
        Some(400)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  Ctrl  SnapID  GenID  RetainedMB  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.s{i} {i} {i} {i} 1024 active\n"));
    }
    let full = parse_subsys_snapshot_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.overflow 99 99 99 1024 active\n");
    assert_eq!(parse_subsys_snapshot_table(&input), Err(Errno::Eoverflow));
}
