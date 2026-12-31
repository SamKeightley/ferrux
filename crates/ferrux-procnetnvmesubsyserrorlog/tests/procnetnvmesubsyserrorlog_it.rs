use ferrux_procnetnvmesubsyserrorlog::{
    MAX_ENTRIES, NvmeSubsysErrorLogEntry, NvmeSubsysErrorLogTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State\r\n",
        "nqn.2024-01.org.example:subsys0  10  64   12   0  active\r\n",
        "\r\n",
        "nqn.2024-01.org.example:subsys1  11  128  200  4  wrapped\r\n",
        "nqn.2024-01.org.example:subsys2  12  0    0    0  disabled\r\n",
    );

    let table = NvmeSubsysErrorLogTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeSubsysErrorLogEntry {
                subnqn: "nqn.2024-01.org.example:subsys0",
                ctrl_id: 10,
                max_entries: 64,
                total_errors: 12,
                overflow_count: 0,
                state: "active",
            },
            NvmeSubsysErrorLogEntry {
                subnqn: "nqn.2024-01.org.example:subsys1",
                ctrl_id: 11,
                max_entries: 128,
                total_errors: 200,
                overflow_count: 4,
                state: "wrapped",
            },
            NvmeSubsysErrorLogEntry {
                subnqn: "nqn.2024-01.org.example:subsys2",
                ctrl_id: 12,
                max_entries: 0,
                total_errors: 0,
                overflow_count: 0,
                state: "disabled",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeSubsysErrorLogTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only = NvmeSubsysErrorLogTable::parse(
        "SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State\n",
    )
    .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeSubsysErrorLogTable::parse("nqn.sub0 7 64 3 0 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_ctrl_id(7).map(|e| e.max_entries), Some(64));
}

#[test]
fn lookups_and_counts_by_subnqn_ctrl_id_and_state() {
    let input = concat!(
        "SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State\n",
        "nqn.a  10  64  10  0  active\n",
        "nqn.a  11  64  90  2  wrapped\n",
        "nqn.b  10  64  5   0  active\n",
    );

    let table = NvmeSubsysErrorLogTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_subnqn("nqn.a").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_subnqn("nqn.missing"), None);
    assert_eq!(table.count_by_subnqn("nqn.a"), 2);
    assert_eq!(table.count_by_subnqn("nqn.b"), 1);

    assert_eq!(table.find_by_ctrl_id(11).map(|e| e.state), Some("wrapped"));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_state("active").map(|e| e.subnqn), Some("nqn.a"));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("wrapped"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State\n",
        "SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State\n",
    );
    assert_eq!(NvmeSubsysErrorLogTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.a  10  64  10  0  active\n",
        "SubNQN  Ctrl  MaxEntries  TotalErrors  Overflow  State\n",
    );
    assert_eq!(NvmeSubsysErrorLogTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "nqn.a 10 64 10 0\n",
        "nqn.a 10 64 10 0 active extra\n",
        "nqn.a -1 64 10 0 active\n",
        "nqn.a +1 64 10 0 active\n",
        "nqn.a 70000 64 10 0 active\n",
        "nqn.a 10 -1 10 0 active\n",
        "nqn.a 10 5000000000 10 0 active\n",
        "nqn.a 10 64 -1 0 active\n",
        "nqn.a 10 64 999999999999999999999 0 active\n",
        "nqn.a 10 64 10 999999999999999999999 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeSubsysErrorLogTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.{i} {i} 64 {i} 0 active\n"));
    }

    let table = NvmeSubsysErrorLogTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_subnqn(&format!("nqn.{}", MAX_ENTRIES - 1))
            .map(|e| e.state),
        Some("active")
    );

    let mut overflow = exact;
    overflow.push_str("nqn.64 64 64 64 0 active\n");
    assert_eq!(
        NvmeSubsysErrorLogTable::parse(&overflow),
        Err(Errno::Eoverflow)
    );
}
