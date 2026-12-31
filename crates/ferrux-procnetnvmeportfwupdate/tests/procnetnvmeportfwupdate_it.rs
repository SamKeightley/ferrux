use ferrux_procnetnvmeportfwupdate::{
    MAX_ENTRIES, NvmePortFwUpdateEntry, NvmePortFwUpdateTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Port  Ctrl  Slot  Version  ProgressPct  State\r\n",
        "1  10  1  1.4.0  100  committed\r\n",
        "\r\n",
        "2  11  2  1.5.0  45  downloading\r\n",
        "3  12  3  1.5.1  0  failed\r\n",
    );

    let table = NvmePortFwUpdateTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmePortFwUpdateEntry {
                port_id: 1,
                ctrl_id: 10,
                slot: 1,
                version: "1.4.0",
                progress_pct: 100,
                state: "committed",
            },
            NvmePortFwUpdateEntry {
                port_id: 2,
                ctrl_id: 11,
                slot: 2,
                version: "1.5.0",
                progress_pct: 45,
                state: "downloading",
            },
            NvmePortFwUpdateEntry {
                port_id: 3,
                ctrl_id: 12,
                slot: 3,
                version: "1.5.1",
                progress_pct: 0,
                state: "failed",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmePortFwUpdateTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmePortFwUpdateTable::parse("Port  Ctrl  Slot  Version  ProgressPct  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmePortFwUpdateTable::parse("4 7 2 2.0.0 75 downloading\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_port_id(4).map(|e| e.slot), Some(2));
}

#[test]
fn lookups_and_counts_by_port_id_ctrl_id_and_state() {
    let input = concat!(
        "Port  Ctrl  Slot  Version  ProgressPct  State\n",
        "1  10  1  1.4.0  100  committed\n",
        "1  11  2  1.5.0  50   downloading\n",
        "2  10  1  1.4.0  100  committed\n",
    );

    let table = NvmePortFwUpdateTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_port_id(1).map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_port_id(99), None);
    assert_eq!(table.count_by_port_id(1), 2);
    assert_eq!(table.count_by_port_id(2), 1);

    assert_eq!(
        table.find_by_ctrl_id(11).map(|e| e.state),
        Some("downloading")
    );
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_state("committed").map(|e| e.port_id), Some(1));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("committed"), 2);
    assert_eq!(table.count_by_state("downloading"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Port  Ctrl  Slot  Version  ProgressPct  State\n",
        "Port  Ctrl  Slot  Version  ProgressPct  State\n",
    );
    assert_eq!(NvmePortFwUpdateTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "1  10  1  1.4.0  100  committed\n",
        "Port  Ctrl  Slot  Version  ProgressPct  State\n",
    );
    assert_eq!(NvmePortFwUpdateTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "1 10 1 1.4.0 50\n",
        "1 10 1 1.4.0 50 committed extra\n",
        "-1 10 1 1.4.0 50 committed\n",
        "+1 10 1 1.4.0 50 committed\n",
        "70000 10 1 1.4.0 50 committed\n",
        "1 70000 1 1.4.0 50 committed\n",
        "1 10 256 1.4.0 50 committed\n",
        "1 10 1 1.4.0 101 committed\n",
        "1 10 1 1.4.0 256 committed\n",
        "nope 10 1 1.4.0 50 committed\n",
    ];

    for case in cases {
        assert_eq!(
            NvmePortFwUpdateTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} 1 1.0.0 100 committed\n"));
    }

    let table = NvmePortFwUpdateTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_port_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("committed")
    );

    let mut overflow = exact;
    overflow.push_str("64 64 1 1.0.0 100 committed\n");
    assert_eq!(NvmePortFwUpdateTable::parse(&overflow), Err(Errno::Eoverflow));
}
