use ferrux_procnetnvmesubsyssmartlog::{
    MAX_ENTRIES, NvmeSubsysSmartLogEntry, NvmeSubsysSmartLogTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State\r\n",
        "nqn.2024-01.org.example:subsys0  10  70  10   0  healthy\r\n",
        "\r\n",
        "nqn.2024-01.org.example:subsys1  11  75  100  1  warning\r\n",
        "nqn.2024-01.org.example:subsys2  12  85  0    3  critical\r\n",
    );

    let table = NvmeSubsysSmartLogTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeSubsysSmartLogEntry {
                subnqn: "nqn.2024-01.org.example:subsys0",
                ctrl_id: 10,
                temp_warn_c: 70,
                avail_spare_thresh_pct: 10,
                critical_warnings: 0,
                state: "healthy",
            },
            NvmeSubsysSmartLogEntry {
                subnqn: "nqn.2024-01.org.example:subsys1",
                ctrl_id: 11,
                temp_warn_c: 75,
                avail_spare_thresh_pct: 100,
                critical_warnings: 1,
                state: "warning",
            },
            NvmeSubsysSmartLogEntry {
                subnqn: "nqn.2024-01.org.example:subsys2",
                ctrl_id: 12,
                temp_warn_c: 85,
                avail_spare_thresh_pct: 0,
                critical_warnings: 3,
                state: "critical",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeSubsysSmartLogTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only = NvmeSubsysSmartLogTable::parse(
        "SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State\n",
    )
    .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeSubsysSmartLogTable::parse("nqn.sub0 7 68 15 0 healthy\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_ctrl_id(7).map(|e| e.temp_warn_c), Some(68));
}

#[test]
fn lookups_and_counts_by_subnqn_ctrl_id_and_state() {
    let input = concat!(
        "SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State\n",
        "nqn.a  10  70  10  0  healthy\n",
        "nqn.a  11  75  20  1  warning\n",
        "nqn.b  10  70  15  0  healthy\n",
    );

    let table = NvmeSubsysSmartLogTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_subnqn("nqn.a").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_subnqn("nqn.missing"), None);
    assert_eq!(table.count_by_subnqn("nqn.a"), 2);
    assert_eq!(table.count_by_subnqn("nqn.b"), 1);

    assert_eq!(table.find_by_ctrl_id(11).map(|e| e.state), Some("warning"));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_state("healthy").map(|e| e.subnqn), Some("nqn.a"));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("healthy"), 2);
    assert_eq!(table.count_by_state("warning"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State\n",
        "SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State\n",
    );
    assert_eq!(NvmeSubsysSmartLogTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.a  10  70  10  0  healthy\n",
        "SubNQN  Ctrl  TempWarnC  AvailSpareThreshPct  CritWarn  State\n",
    );
    assert_eq!(NvmeSubsysSmartLogTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "nqn.a 10 70 10 0\n",
        "nqn.a 10 70 10 0 healthy extra\n",
        "nqn.a -1 70 10 0 healthy\n",
        "nqn.a +1 70 10 0 healthy\n",
        "nqn.a 70000 70 10 0 healthy\n",
        "nqn.a 10 70000 10 0 healthy\n",
        "nqn.a 10 70 101 0 healthy\n",
        "nqn.a 10 70 256 0 healthy\n",
        "nqn.a 10 70 10 256 healthy\n",
        "nqn.a 10 70 10 -1 healthy\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeSubsysSmartLogTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.{i} {i} 70 10 0 healthy\n"));
    }

    let table = NvmeSubsysSmartLogTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_subnqn(&format!("nqn.{}", MAX_ENTRIES - 1))
            .map(|e| e.state),
        Some("healthy")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.64 64 70 10 0 healthy\n");
    assert_eq!(
        NvmeSubsysSmartLogTable::parse(&overflow),
        Err(Errno::Eoverflow)
    );
}
