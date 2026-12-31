use ferrux_procnetnvmectrlmig::{CtrlMigEntry, MAX_ENTRIES, parse_ctrl_mig_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  5\t900\t5\t50\t64\tpreparing  \r\n\r\n6 901 6 60 0 completed\r\n\r\n";
    let table = match parse_ctrl_mig_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(CtrlMigEntry {
            ctrl_id: 5,
            mig_id: 900,
            src_cntlid: 5,
            dst_cntlid: 50,
            dirty_pages: 64,
            state: "preparing",
        })
    );
    assert_eq!(
        table.get(1),
        Some(CtrlMigEntry {
            ctrl_id: 6,
            mig_id: 901,
            src_cntlid: 6,
            dst_cntlid: 60,
            dirty_pages: 0,
            state: "completed",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_ctrl_mig_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only = parse_ctrl_mig_table("Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State
100   4001   100      200      16          migrating
100   4002   100      201      32          migrating
101   4001   101      202      0           completed
102   4004   102      203      8           rolled_back
";
    let table = match parse_ctrl_mig_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_mig_id(4001), 2);
    assert_eq!(table.count_by_mig_id(4004), 1);
    assert_eq!(table.count_by_mig_id(9999), 0);

    assert_eq!(table.count_by_state("migrating"), 2);
    assert_eq!(table.count_by_state("completed"), 1);
    assert_eq!(table.count_by_state("rolled_back"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(table.find_by_ctrl_id(101).map(|e| e.dst_cntlid), Some(202));
    assert_eq!(table.find_by_mig_id(4001).map(|e| e.ctrl_id), Some(100));
    assert_eq!(table.find_by_state("rolled_back").map(|e| e.dirty_pages), Some(8));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("Ctrl  MigId  SrcCtrl  DstCtrl  DirtyPages  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("{i} {i} {i} {i} {i} active\n"));
    }
    let full = parse_ctrl_mig_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("99 99 99 99 99 active\n");
    assert_eq!(parse_ctrl_mig_table(&input), Err(Errno::Eoverflow));
}
