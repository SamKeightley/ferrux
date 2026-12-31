use ferrux_procnetnvmeportsanitize::{MAX_ENTRIES, NvmePortSanitizeEntry, NvmePortSanitizeTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Port  Ctrl  Action  ProgressPct  EstSec  State\r\n",
        "1  10  crypto_erase  100  0  completed\r\n",
        "\r\n",
        "2  11  block_erase  42  180  active\r\n",
        "3  12  overwrite  0  3600  failed\r\n",
    );

    let table = NvmePortSanitizeTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmePortSanitizeEntry {
                port_id: 1,
                ctrl_id: 10,
                action: "crypto_erase",
                progress_pct: 100,
                estimated_sec: 0,
                state: "completed",
            },
            NvmePortSanitizeEntry {
                port_id: 2,
                ctrl_id: 11,
                action: "block_erase",
                progress_pct: 42,
                estimated_sec: 180,
                state: "active",
            },
            NvmePortSanitizeEntry {
                port_id: 3,
                ctrl_id: 12,
                action: "overwrite",
                progress_pct: 0,
                estimated_sec: 3600,
                state: "failed",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmePortSanitizeTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmePortSanitizeTable::parse("Port  Ctrl  Action  ProgressPct  EstSec  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmePortSanitizeTable::parse("4 7 block_erase 75 60 active\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_port_id(4).map(|e| e.ctrl_id), Some(7));
}

#[test]
fn lookups_and_counts_by_port_id_ctrl_id_and_state() {
    let input = concat!(
        "Port  Ctrl  Action  ProgressPct  EstSec  State\n",
        "1  10  crypto_erase  100  0  completed\n",
        "1  11  block_erase   50   90  active\n",
        "2  10  crypto_erase  100  0  completed\n",
    );

    let table = NvmePortSanitizeTable::parse(input).expect("valid table should parse");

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
        "Port  Ctrl  Action  ProgressPct  EstSec  State\n",
        "Port  Ctrl  Action  ProgressPct  EstSec  State\n",
    );
    assert_eq!(NvmePortSanitizeTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "1  10  crypto_erase  100  0  completed\n",
        "Port  Ctrl  Action  ProgressPct  EstSec  State\n",
    );
    assert_eq!(NvmePortSanitizeTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "1 2 block_erase 50 10\n",
        "1 2 block_erase 50 10 active extra\n",
        "-1 2 block_erase 50 10 active\n",
        "+1 2 block_erase 50 10 active\n",
        "70000 2 block_erase 50 10 active\n",
        "1 70000 block_erase 50 10 active\n",
        "1 2 block_erase 101 10 active\n",
        "1 2 block_erase 256 10 active\n",
        "1 2 block_erase 50 4294967296 active\n",
        "nope 2 block_erase 50 10 active\n",
    ];

    for case in cases {
        assert_eq!(
            NvmePortSanitizeTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} block_erase 100 0 completed\n"));
    }

    let table = NvmePortSanitizeTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_port_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("completed")
    );

    let mut overflow = exact;
    overflow.push_str("64 64 block_erase 100 0 completed\n");
    assert_eq!(NvmePortSanitizeTable::parse(&overflow), Err(Errno::Eoverflow));
}
