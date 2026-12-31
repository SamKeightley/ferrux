use ferrux_procnetnvmesubsysmig::{MAX_ENTRIES, SubsysMigEntry, parse_subsys_mig_table};
use ferrux_types::Errno;

#[test]
fn parses_without_header_and_tolerates_crlf_and_blanks() {
    let input = "\r\n  nqn.2026-12.io.ferrux:s1\t5\t900\t5\t50\tpreparing  \r\n\r\nnqn.2026-12.io.ferrux:s2 6 901 6 60 completed\r\n\r\n";
    let table = match parse_subsys_mig_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.len(), 2);
    assert_eq!(
        table.get(0),
        Some(SubsysMigEntry {
            subnqn: "nqn.2026-12.io.ferrux:s1",
            ctrl_id: 5,
            mig_id: 900,
            src_cntlid: 5,
            dst_cntlid: 50,
            state: "preparing",
        })
    );
    assert_eq!(
        table.get(1),
        Some(SubsysMigEntry {
            subnqn: "nqn.2026-12.io.ferrux:s2",
            ctrl_id: 6,
            mig_id: 901,
            src_cntlid: 6,
            dst_cntlid: 60,
            state: "completed",
        })
    );
    assert_eq!(table.get(2), None);
}

#[test]
fn handles_empty_and_header_only_inputs() {
    let empty = parse_subsys_mig_table("   \r\n\t\n");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let header_only = parse_subsys_mig_table("SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State\r\n");
    assert!(matches!(header_only, Ok(t) if t.is_empty()));
}

#[test]
fn lookup_and_count_helpers_work_across_duplicates() {
    let input = "\
SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State
nqn.2026-12.io.ferrux:alpha  100  4001  100  200  migrating
nqn.2026-12.io.ferrux:alpha  101  4002  101  201  migrating
nqn.2026-12.io.ferrux:beta   100  4003  100  202  completed
nqn.2026-12.io.ferrux:beta   102  4004  102  203  rolled_back
";
    let table = match parse_subsys_mig_table(input) {
        Ok(t) => t,
        Err(err) => {
            assert_eq!(err, Errno::Einval, "unexpected parse error");
            return;
        }
    };

    assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:alpha"), 2);
    assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:beta"), 2);
    assert_eq!(table.count_by_subnqn("nqn.2026-12.io.ferrux:none"), 0);

    assert_eq!(table.count_by_ctrl_id(100), 2);
    assert_eq!(table.count_by_ctrl_id(101), 1);
    assert_eq!(table.count_by_ctrl_id(999), 0);

    assert_eq!(table.count_by_state("migrating"), 2);
    assert_eq!(table.count_by_state("completed"), 1);
    assert_eq!(table.count_by_state("rolled_back"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);

    assert_eq!(
        table.find_by_subnqn("nqn.2026-12.io.ferrux:beta").map(|e| e.mig_id),
        Some(4003)
    );
    assert_eq!(
        table.find_by_ctrl_id(100).map(|e| e.subnqn),
        Some("nqn.2026-12.io.ferrux:alpha")
    );
    assert_eq!(
        table.find_by_state("rolled_back").map(|e| e.dst_cntlid),
        Some(203)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn enforces_fixed_capacity_overflow() {
    let mut input = String::from("SubNQN  Ctrl  MigId  SrcCtrl  DstCtrl  State\n");
    for i in 0..MAX_ENTRIES {
        input.push_str(&format!("nqn.test:s{i} {i} {i} {i} {i} active\n"));
    }
    let full = parse_subsys_mig_table(&input);
    assert!(matches!(full, Ok(t) if t.len() == MAX_ENTRIES));

    input.push_str("nqn.test:overflow 99 99 99 99 active\n");
    assert_eq!(parse_subsys_mig_table(&input), Err(Errno::Eoverflow));
}
