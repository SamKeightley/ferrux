use ferrux_procnetnvmeportselftest::{
    MAX_ENTRIES, NvmePortSelftestEntry, NvmePortSelftestTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Port  Ctrl  Mode  ProgressPct  Result  State\r\n",
        "1  10  short  100  pass  completed\r\n",
        "\r\n",
        "2  11  extended  40  running  active\r\n",
        "3  12  short  0  aborted  idle\r\n",
    );

    let table = NvmePortSelftestTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmePortSelftestEntry {
                port_id: 1,
                ctrl_id: 10,
                mode: "short",
                progress_pct: 100,
                result: "pass",
                state: "completed",
            },
            NvmePortSelftestEntry {
                port_id: 2,
                ctrl_id: 11,
                mode: "extended",
                progress_pct: 40,
                result: "running",
                state: "active",
            },
            NvmePortSelftestEntry {
                port_id: 3,
                ctrl_id: 12,
                mode: "short",
                progress_pct: 0,
                result: "aborted",
                state: "idle",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmePortSelftestTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only = NvmePortSelftestTable::parse("Port  Ctrl  Mode  ProgressPct  Result  State\n")
        .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmePortSelftestTable::parse("4 7 short 75 pass active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_port_id(4).map(|e| e.ctrl_id), Some(7));
}

#[test]
fn lookups_and_counts_by_port_id_ctrl_id_and_state() {
    let input = concat!(
        "Port  Ctrl  Mode  ProgressPct  Result  State\n",
        "1  10  short     100  pass     completed\n",
        "1  11  extended  50   running  active\n",
        "2  10  short     100  pass     completed\n",
    );

    let table = NvmePortSelftestTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_port_id(1).map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_port_id(99), None);
    assert_eq!(table.count_by_port_id(1), 2);
    assert_eq!(table.count_by_port_id(2), 1);

    assert_eq!(table.find_by_ctrl_id(11).map(|e| e.state), Some("active"));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_state("completed").map(|e| e.port_id), Some(1));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("completed"), 2);
    assert_eq!(table.count_by_state("active"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Port  Ctrl  Mode  ProgressPct  Result  State\n",
        "Port  Ctrl  Mode  ProgressPct  Result  State\n",
    );
    assert_eq!(NvmePortSelftestTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "1  10  short  100  pass  completed\n",
        "Port  Ctrl  Mode  ProgressPct  Result  State\n",
    );
    assert_eq!(NvmePortSelftestTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "1 10 short 50 pass\n",
        "1 10 short 50 pass active extra\n",
        "-1 10 short 50 pass active\n",
        "+1 10 short 50 pass active\n",
        "70000 10 short 50 pass active\n",
        "1 70000 short 50 pass active\n",
        "1 10 short 101 pass active\n",
        "1 10 short 256 pass active\n",
        "nope 10 short 50 pass active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmePortSelftestTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} short 100 pass completed\n"));
    }

    let table = NvmePortSelftestTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_port_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("completed")
    );

    let mut overflow = exact;
    overflow.push_str("64 64 short 100 pass completed\n");
    assert_eq!(NvmePortSelftestTable::parse(&overflow), Err(Errno::Eoverflow));
}
