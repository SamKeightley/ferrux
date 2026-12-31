use ferrux_procnetnvmectrlfdp::{
    CtrlFdpEntry, CtrlFdpTable, MAX_ENTRIES, parse_ctrl_fdp_table,
};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = "\r\n\
Ctrl   EndGrpId  ReclaimGroups  Handles  MediaBytes   State\r\n\
\r\n\
nvme0  1         16             64       10737418240  enabled\r\n\
nvme1  2         8              32       21474836480  enabled\r\n\
nvme0  2         4              16       42949672960  disabled\r\n\
\r\n";

    let table = parse_ctrl_fdp_table(input).expect("valid CRLF table");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.find_by_ctrl_id("nvme1"),
        Some(&CtrlFdpEntry {
            ctrl_id: "nvme1",
            endgrp_id: 2,
            reclaim_groups: 8,
            handles: 32,
            media_bytes: 21_474_836_480,
            state: "enabled",
        })
    );
    assert_eq!(table.count_by_ctrl_id("nvme0"), 2);
    assert_eq!(table.count_by_ctrl_id("nvme9"), 0);

    assert_eq!(table.find_by_endgrp_id(2).map(|e| e.handles), Some(32));
    assert_eq!(table.count_by_endgrp_id(2), 2);
    assert_eq!(table.find_by_endgrp_id(99), None);

    assert_eq!(
        table.find_by_state("disabled").map(|e| e.media_bytes),
        Some(42_949_672_960)
    );
    assert_eq!(table.count_by_state("enabled"), 2);
    assert_eq!(table.count_by_state("degraded"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = parse_ctrl_fdp_table("   \r\n\n\t  ").expect("empty input");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);
    assert_eq!(CtrlFdpTable::default(), empty);

    let input = "nvme3 4 12 48 8192 enabled\n";
    let table = parse_ctrl_fdp_table(input).expect("headerless row");
    assert_eq!(table.len(), 1);
    let collected: Vec<_> = table.iter().copied().collect();
    assert_eq!(
        collected,
        vec![CtrlFdpEntry {
            ctrl_id: "nvme3",
            endgrp_id: 4,
            reclaim_groups: 12,
            handles: 48,
            media_bytes: 8192,
            state: "enabled",
        }]
    );
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let too_few = "nvme0 1 16 64 4096\n";
    assert_eq!(parse_ctrl_fdp_table(too_few), Err(Errno::Einval));

    let too_many = "nvme0 1 16 64 4096 enabled extra\n";
    assert_eq!(parse_ctrl_fdp_table(too_many), Err(Errno::Einval));

    let bad_endgrp = "nvme0 70000 16 64 4096 enabled\n";
    assert_eq!(parse_ctrl_fdp_table(bad_endgrp), Err(Errno::Einval));

    let bad_rg = "nvme0 1 abc 64 4096 enabled\n";
    assert_eq!(parse_ctrl_fdp_table(bad_rg), Err(Errno::Einval));

    let bad_handles = "nvme0 1 16 -5 4096 enabled\n";
    assert_eq!(parse_ctrl_fdp_table(bad_handles), Err(Errno::Einval));

    let bad_bytes = "nvme0 1 16 64 nope enabled\n";
    assert_eq!(parse_ctrl_fdp_table(bad_bytes), Err(Errno::Einval));

    let dup_header = "\
ctrl endgrpid reclaimgroups handles mediabytes state
CTRL ENDGRPID RECLAIMGROUPS HANDLES MEDIABYTES STATE
";
    assert_eq!(parse_ctrl_fdp_table(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
nvme0 1 16 64 4096 enabled
Ctrl EndGrpId ReclaimGroups Handles MediaBytes State
";
    assert_eq!(parse_ctrl_fdp_table(misplaced_header), Err(Errno::Einval));
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        use std::fmt::Write as _;
        writeln!(exact, "nvme{} {i} 8 32 4096 enabled", i % 4).unwrap();
    }
    let table = parse_ctrl_fdp_table(&exact).expect("exact capacity");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_ctrl_id("nvme0"), MAX_ENTRIES / 4);

    exact.push_str("nvme0 64 8 32 4096 enabled\n");
    assert_eq!(parse_ctrl_fdp_table(&exact), Err(Errno::Eoverflow));
}
