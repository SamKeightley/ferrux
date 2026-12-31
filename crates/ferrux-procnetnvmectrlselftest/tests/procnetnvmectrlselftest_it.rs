use ferrux_procnetnvmectrlselftest::{
    MAX_ENTRIES, NvmeCtrlSelftestEntry, NvmeCtrlSelftestTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Ctrl  Mode  ProgressPct  Passed  Failed  State\r\n",
        "10  short  100  12  0  completed\r\n",
        "\r\n",
        "11  extended  40  3  1  active\r\n",
        "12  vendor  0  0  2  idle\r\n",
    );

    let table = NvmeCtrlSelftestTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeCtrlSelftestEntry {
                ctrl_id: 10,
                mode: "short",
                progress_pct: 100,
                passed: 12,
                failed: 0,
                state: "completed",
            },
            NvmeCtrlSelftestEntry {
                ctrl_id: 11,
                mode: "extended",
                progress_pct: 40,
                passed: 3,
                failed: 1,
                state: "active",
            },
            NvmeCtrlSelftestEntry {
                ctrl_id: 12,
                mode: "vendor",
                progress_pct: 0,
                passed: 0,
                failed: 2,
                state: "idle",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeCtrlSelftestTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only = NvmeCtrlSelftestTable::parse("Ctrl  Mode  ProgressPct  Passed  Failed  State\n")
        .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeCtrlSelftestTable::parse("7 short 75 5 0 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_ctrl_id(7).map(|e| e.passed), Some(5));
}

#[test]
fn lookups_and_counts_by_ctrl_id_mode_and_state() {
    let input = concat!(
        "Ctrl  Mode  ProgressPct  Passed  Failed  State\n",
        "10  short     100  12  0  completed\n",
        "10  extended  50   3   1  active\n",
        "11  short     100  4   0  completed\n",
    );

    let table = NvmeCtrlSelftestTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.mode), Some("short"));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_mode("extended").map(|e| e.failed), Some(1));
    assert_eq!(table.find_by_mode("none"), None);
    assert_eq!(table.count_by_mode("short"), 2);
    assert_eq!(table.count_by_mode("extended"), 1);

    assert_eq!(table.find_by_state("completed").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("completed"), 2);
    assert_eq!(table.count_by_state("active"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Ctrl  Mode  ProgressPct  Passed  Failed  State\n",
        "Ctrl  Mode  ProgressPct  Passed  Failed  State\n",
    );
    assert_eq!(NvmeCtrlSelftestTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "10  short  100  12  0  completed\n",
        "Ctrl  Mode  ProgressPct  Passed  Failed  State\n",
    );
    assert_eq!(NvmeCtrlSelftestTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "10 short 50 1 0\n",
        "10 short 50 1 0 active extra\n",
        "-1 short 50 1 0 active\n",
        "+1 short 50 1 0 active\n",
        "70000 short 50 1 0 active\n",
        "10 short 101 1 0 active\n",
        "10 short 256 1 0 active\n",
        "10 short 50 4294967296 0 active\n",
        "10 short 50 1 4294967296 active\n",
        "nope short 50 1 0 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeCtrlSelftestTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} short 100 1 0 completed\n"));
    }

    let table = NvmeCtrlSelftestTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_ctrl_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("completed")
    );

    let mut overflow = exact;
    overflow.push_str("64 short 100 1 0 completed\n");
    assert_eq!(NvmeCtrlSelftestTable::parse(&overflow), Err(Errno::Eoverflow));
}
