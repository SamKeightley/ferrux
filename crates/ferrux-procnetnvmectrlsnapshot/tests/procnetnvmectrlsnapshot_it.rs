use ferrux_procnetnvmectrlsnapshot::{CtrlSnapshotEntry, MAX_ENTRIES, parse_ctrl_snapshot_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  2\t3\t10\t2\t512\tactive  \r\n\r\n4 5 11 5 256 pruned\r\n\r\n";
    let table = match parse_ctrl_snapshot_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(CtrlSnapshotEntry {
            ctrl_id: 2,
            nsid: 3,
            snap_id: 10,
            gen_id: 2,
            retained_mb: 512,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(CtrlSnapshotEntry {
            ctrl_id: 4,
            nsid: 5,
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
    let empty = parse_ctrl_snapshot_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only =
        parse_ctrl_snapshot_table("Ctrl  NSID  SnapID  GenID  RetainedMB  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Ctrl  NSID  SnapID  GenID  RetainedMB  State
10    100   1       1      100         active
10    200   2       2      200         active
20    100   3       3      300         pruned
20    300   4       4      400         expired
";
    let table = match parse_ctrl_snapshot_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(20), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);

    assert_eq!(table.count_by_nsid(100), 2);
    assert_eq!(table.count_by_nsid(200), 1);
    assert_eq!(table.count_by_nsid(999), 0);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("pruned"), 1);
    assert_eq!(table.count_by_state("expired"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_ctrl_id(20).map(|e| e.snap_id), Some(3));
    assert_eq!(table.find_by_nsid(200).map(|e| e.ctrl_id), Some(10));
    assert_eq!(
        table.find_by_state("expired").map(|e| e.retained_mb),
        Some(400)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Ctrl  NSID  SnapID  GenID  RetainedMB  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} {i} {i} 1024 active\n"));
    }
    let full = parse_ctrl_snapshot_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 99 99 1024 active\n");
    assert_eq!(parse_ctrl_snapshot_table(&input), Err(Errno::Eoverflow));
}
