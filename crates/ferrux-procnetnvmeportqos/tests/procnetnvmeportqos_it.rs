use ferrux_procnetnvmeportqos::{
    MAX_ENTRIES, PortQosEntry, PortQosTable, parse_port_qos_table,
};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() {
    let input = "\r\n\
Port  Ctrl   NSID  IopsLimit  BwMbps  State\r\n\
\r\n\
1     nvme0  1     100000     2500    active\r\n\
1     nvme1  2     50000      1250    active\r\n\
2     nvme0  3     25000      625     throttled\r\n\
\r\n";

    let table = parse_port_qos_table(input).expect("valid CRLF table");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.find_by_port_id("2"),
        Some(&PortQosEntry {
            port_id: "2",
            ctrl_id: "nvme0",
            nsid: 3,
            iops_limit: 25_000,
            bw_mbps: 625,
            state: "throttled",
        })
    );
    assert_eq!(table.count_by_port_id("1"), 2);
    assert_eq!(table.count_by_port_id("9"), 0);

    assert_eq!(
        table.find_by_ctrl_id("nvme1").map(|e| e.bw_mbps),
        Some(1250)
    );
    assert_eq!(table.count_by_ctrl_id("nvme0"), 2);
    assert_eq!(table.find_by_ctrl_id("nvme9"), None);

    assert_eq!(
        table.find_by_state("throttled").map(|e| e.iops_limit),
        Some(25_000)
    );
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("disabled"), 0);
}

#[test]
fn parses_headerless_and_empty_inputs() {
    let empty = parse_port_qos_table("   \r\n\n\t  ").expect("empty input");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);
    assert_eq!(PortQosTable::default(), empty);

    let input = "7 nvme3 4 75000 1800 active\n";
    let table = parse_port_qos_table(input).expect("headerless row");
    assert_eq!(table.len(), 1);
    let collected: Vec<_> = table.iter().copied().collect();
    assert_eq!(
        collected,
        vec![PortQosEntry {
            port_id: "7",
            ctrl_id: "nvme3",
            nsid: 4,
            iops_limit: 75_000,
            bw_mbps: 1800,
            state: "active",
        }]
    );
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let too_few = "1 nvme0 1 100000 2500\n";
    assert_eq!(parse_port_qos_table(too_few), Err(Errno::Einval));

    let too_many = "1 nvme0 1 100000 2500 active extra\n";
    assert_eq!(parse_port_qos_table(too_many), Err(Errno::Einval));

    let bad_nsid = "1 nvme0 abc 100000 2500 active\n";
    assert_eq!(parse_port_qos_table(bad_nsid), Err(Errno::Einval));

    let bad_iops = "1 nvme0 1 -5 2500 active\n";
    assert_eq!(parse_port_qos_table(bad_iops), Err(Errno::Einval));

    let bad_bw = "1 nvme0 1 100000 nope active\n";
    assert_eq!(parse_port_qos_table(bad_bw), Err(Errno::Einval));

    let dup_header = "\
port ctrl nsid iopslimit bwmbps state
PORT CTRL NSID IOPSLIMIT BWMBPS STATE
";
    assert_eq!(parse_port_qos_table(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
1 nvme0 1 100000 2500 active
Port Ctrl NSID IopsLimit BwMbps State
";
    assert_eq!(parse_port_qos_table(misplaced_header), Err(Errno::Einval));
}

#[test]
fn enforces_exact_capacity_and_overflow() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        use std::fmt::Write as _;
        writeln!(exact, "p{i} nvme{} {i} 10000 500 active", i % 4).unwrap();
    }
    let table = parse_port_qos_table(&exact).expect("exact capacity");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.count_by_ctrl_id("nvme0"), MAX_ENTRIES / 4);

    exact.push_str("p64 nvme0 64 10000 500 active\n");
    assert_eq!(parse_port_qos_table(&exact), Err(Errno::Eoverflow));
}
