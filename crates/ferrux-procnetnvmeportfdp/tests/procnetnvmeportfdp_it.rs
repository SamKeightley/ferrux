use ferrux_procnetnvmeportfdp::{
    MAX_ENTRIES, PortFdpEntry, PortFdpTable, parse_port_fdp_table,
};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = "\r\n\
Port  Ctrl   EndGrpId  ReclaimGroups  Handles  State\r\n\
\r\n\
1     nvme0  1         16             64       enabled\r\n\
1     nvme1  2         8              32       enabled\r\n\
2     nvme0  3         4              16       disabled\r\n\
\r\n";

    let table = parse_port_fdp_table(input).expect("valid CRLF table");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.find_by_port_id("2"),
        Some(&PortFdpEntry {
            port_id: "2",
            ctrl_id: "nvme0",
            endgrp_id: 3,
            reclaim_groups: 4,
            handles: 16,
            state: "disabled",
        })
    );
    assert_eq!(table.count_by_port_id("1"), 2);
    assert_eq!(table.count_by_port_id("9"), 0);

    assert_eq!(table.find_by_ctrl_id("nvme1").map(|e| e.handles), Some(32));
    assert_eq!(table.count_by_ctrl_id("nvme0"), 2);
    assert_eq!(table.find_by_ctrl_id("nvme9"), None);

    assert_eq!(
        table.find_by_state("disabled").map(|e| e.reclaim_groups),
        Some(4)
    );
    assert_eq!(table.count_by_state("enabled"), 2);
    assert_eq!(table.count_by_state("degraded"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = parse_port_fdp_table("   \r\n\n\t  ").expect("empty input");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);
    assert_eq!(PortFdpTable::default(), empty);

    let input = "7 nvme3 4 12 48 enabled\n";
    let table = parse_port_fdp_table(input).expect("headerless row");
    assert_eq!(table.len(), 1);
    let collected: Vec<_> = table.iter().copied().collect();
    assert_eq!(
        collected,
        vec![PortFdpEntry {
            port_id: "7",
            ctrl_id: "nvme3",
            endgrp_id: 4,
            reclaim_groups: 12,
            handles: 48,
            state: "enabled",
        }]
    );
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let too_few = "1 nvme0 1 16 64\n";
    assert_eq!(parse_port_fdp_table(too_few), Err(Errno::Einval));

    let too_many = "1 nvme0 1 16 64 enabled extra\n";
    assert_eq!(parse_port_fdp_table(too_many), Err(Errno::Einval));

    let bad_endgrp = "1 nvme0 70000 16 64 enabled\n";
    assert_eq!(parse_port_fdp_table(bad_endgrp), Err(Errno::Einval));

    let bad_rg = "1 nvme0 1 abc 64 enabled\n";
    assert_eq!(parse_port_fdp_table(bad_rg), Err(Errno::Einval));

    let bad_handles = "1 nvme0 1 16 -5 enabled\n";
    assert_eq!(parse_port_fdp_table(bad_handles), Err(Errno::Einval));

    let dup_header = "\
port ctrl endgrpid reclaimgroups handles state
PORT CTRL ENDGRPID RECLAIMGROUPS HANDLES STATE
";
    assert_eq!(parse_port_fdp_table(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
1 nvme0 1 16 64 enabled
Port Ctrl EndGrpId ReclaimGroups Handles State
";
    assert_eq!(parse_port_fdp_table(misplaced_header), Err(Errno::Einval));
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        use std::fmt::Write as _;
        writeln!(exact, "p{i} nvme{} 1 8 32 enabled", i % 4).unwrap();
    }
    let table = parse_port_fdp_table(&exact).expect("exact capacity");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_ctrl_id("nvme0"), MAX_ENTRIES / 4);

    exact.push_str("p64 nvme0 1 8 32 enabled\n");
    assert_eq!(parse_port_fdp_table(&exact), Err(Errno::Eoverflow));
}
