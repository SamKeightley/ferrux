use ferrux_procnetnvmeportnvmset::{
    MAX_ENTRIES, PortNvmSetEntry, PortNvmSetTable, parse_port_nvm_set_table,
};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = "\r\n\
Port  Ctrl   NvmSetId  EndGrpId  CapGB  State\r\n\
\r\n\
1     nvme0  1         1         1024   online\r\n\
1     nvme1  2         1         2048   online\r\n\
2     nvme0  3         2         4096   offline\r\n\
\r\n";

    let table = parse_port_nvm_set_table(input).expect("valid CRLF table");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.find_by_port_id("2"),
        Some(&PortNvmSetEntry {
            port_id: "2",
            ctrl_id: "nvme0",
            nvmset_id: 3,
            endgrp_id: 2,
            cap_gb: 4096,
            state: "offline",
        })
    );
    assert_eq!(table.count_by_port_id("1"), 2);
    assert_eq!(table.count_by_port_id("9"), 0);

    assert_eq!(
        table.find_by_ctrl_id("nvme1").map(|e| e.nvmset_id),
        Some(2)
    );
    assert_eq!(table.count_by_ctrl_id("nvme0"), 2);
    assert_eq!(table.find_by_ctrl_id("nvme9"), None);

    assert_eq!(
        table.find_by_state("offline").map(|e| e.cap_gb),
        Some(4096)
    );
    assert_eq!(table.count_by_state("online"), 2);
    assert_eq!(table.count_by_state("degraded"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = parse_port_nvm_set_table("   \r\n\n\t  ").expect("empty input");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);
    assert_eq!(PortNvmSetTable::default(), empty);

    let input = "7 nvme3 12 4 8192 readonly\n";
    let table = parse_port_nvm_set_table(input).expect("headerless row");
    assert_eq!(table.len(), 1);
    let collected: Vec<_> = table.iter().copied().collect();
    assert_eq!(
        collected,
        vec![PortNvmSetEntry {
            port_id: "7",
            ctrl_id: "nvme3",
            nvmset_id: 12,
            endgrp_id: 4,
            cap_gb: 8192,
            state: "readonly",
        }]
    );
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let too_few = "1 nvme0 1 1 1024\n";
    assert_eq!(parse_port_nvm_set_table(too_few), Err(Errno::Einval));

    let too_many = "1 nvme0 1 1 1024 online extra\n";
    assert_eq!(parse_port_nvm_set_table(too_many), Err(Errno::Einval));

    let bad_nvmset = "1 nvme0 70000 1 1024 online\n";
    assert_eq!(parse_port_nvm_set_table(bad_nvmset), Err(Errno::Einval));

    let bad_endgrp = "1 nvme0 1 abc 1024 online\n";
    assert_eq!(parse_port_nvm_set_table(bad_endgrp), Err(Errno::Einval));

    let bad_cap = "1 nvme0 1 1 -5 online\n";
    assert_eq!(parse_port_nvm_set_table(bad_cap), Err(Errno::Einval));

    let dup_header = "\
port ctrl nvmsetid endgrpid capgb state
PORT CTRL NVMSETID ENDGRPID CAPGB STATE
";
    assert_eq!(parse_port_nvm_set_table(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
1 nvme0 1 1 1024 online
Port Ctrl NvmSetId EndGrpId CapGB State
";
    assert_eq!(
        parse_port_nvm_set_table(misplaced_header),
        Err(Errno::Einval)
    );
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        use std::fmt::Write as _;
        writeln!(exact, "p{i} nvme{} {i} 1 100 online", i % 4).unwrap();
    }
    let table = parse_port_nvm_set_table(&exact).expect("exact capacity");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_ctrl_id("nvme0"), MAX_ENTRIES / 4);

    exact.push_str("p64 nvme0 64 1 100 online\n");
    assert_eq!(parse_port_nvm_set_table(&exact), Err(Errno::Eoverflow));
}
