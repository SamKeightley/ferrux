use ferrux_procnetnvmectrlsanitize::{MAX_ENTRIES, NvmeCtrlSanitizeEntry, NvmeCtrlSanitizeTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Ctrl  Action  ProgressPct  Passes  Errors  State\r\n",
        "10  crypto_erase  100  1  0  completed\r\n",
        "\r\n",
        "11  block_erase  42  3  0  active\r\n",
        "12  overwrite  0  2  5  failed\r\n",
    );

    let table = NvmeCtrlSanitizeTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeCtrlSanitizeEntry {
                ctrl_id: 10,
                action: "crypto_erase",
                progress_pct: 100,
                passes: 1,
                errors: 0,
                state: "completed",
            },
            NvmeCtrlSanitizeEntry {
                ctrl_id: 11,
                action: "block_erase",
                progress_pct: 42,
                passes: 3,
                errors: 0,
                state: "active",
            },
            NvmeCtrlSanitizeEntry {
                ctrl_id: 12,
                action: "overwrite",
                progress_pct: 0,
                passes: 2,
                errors: 5,
                state: "failed",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeCtrlSanitizeTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmeCtrlSanitizeTable::parse("Ctrl  Action  ProgressPct  Passes  Errors  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeCtrlSanitizeTable::parse("7 block_erase 75 1 0 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_ctrl_id(7).map(|e| e.passes), Some(1));
}

#[test]
fn lookups_and_counts_by_ctrl_id_action_and_state() {
    let input = concat!(
        "Ctrl  Action  ProgressPct  Passes  Errors  State\n",
        "10  crypto_erase  100  1  0  completed\n",
        "10  block_erase   50   2  1  active\n",
        "11  crypto_erase  100  1  0  completed\n",
    );

    let table = NvmeCtrlSanitizeTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.action), Some("crypto_erase"));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_action("block_erase").map(|e| e.errors), Some(1));
    assert_eq!(table.find_by_action("none"), None);
    assert_eq!(table.count_by_action("crypto_erase"), 2);
    assert_eq!(table.count_by_action("block_erase"), 1);

    assert_eq!(table.find_by_state("completed").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("completed"), 2);
    assert_eq!(table.count_by_state("active"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Ctrl  Action  ProgressPct  Passes  Errors  State\n",
        "Ctrl  Action  ProgressPct  Passes  Errors  State\n",
    );
    assert_eq!(NvmeCtrlSanitizeTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "10  crypto_erase  100  1  0  completed\n",
        "Ctrl  Action  ProgressPct  Passes  Errors  State\n",
    );
    assert_eq!(NvmeCtrlSanitizeTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "1 block_erase 50 1 0\n",
        "1 block_erase 50 1 0 active extra\n",
        "-1 block_erase 50 1 0 active\n",
        "+1 block_erase 50 1 0 active\n",
        "70000 block_erase 50 1 0 active\n",
        "1 block_erase 101 1 0 active\n",
        "1 block_erase 256 1 0 active\n",
        "1 block_erase 50 4294967296 0 active\n",
        "1 block_erase 50 1 18446744073709551616 active\n",
        "nope block_erase 50 1 0 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeCtrlSanitizeTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} block_erase 100 1 0 completed\n"));
    }

    let table = NvmeCtrlSanitizeTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_ctrl_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("completed")
    );

    let mut overflow = exact;
    overflow.push_str("64 block_erase 100 1 0 completed\n");
    assert_eq!(NvmeCtrlSanitizeTable::parse(&overflow), Err(Errno::Eoverflow));
}
