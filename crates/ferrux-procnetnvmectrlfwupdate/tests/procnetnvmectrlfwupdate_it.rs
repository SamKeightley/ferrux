use ferrux_procnetnvmectrlfwupdate::{
    MAX_ENTRIES, NvmeCtrlFwUpdateEntry, NvmeCtrlFwUpdateTable,
};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "\r\n",
        "Ctrl  Slot  Version  ActiveSlot  Errors  State\r\n",
        "10  1  1.4.0  1  0  committed\r\n",
        "\r\n",
        "11  2  1.5.0  1  2  downloading\r\n",
        "12  3  1.5.1  2  5  failed\r\n",
    );

    let table = NvmeCtrlFwUpdateTable::parse(input).expect("valid table should parse");
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    assert_eq!(
        table.entries(),
        &[
            NvmeCtrlFwUpdateEntry {
                ctrl_id: 10,
                slot: 1,
                version: "1.4.0",
                active_slot: 1,
                errors: 0,
                state: "committed",
            },
            NvmeCtrlFwUpdateEntry {
                ctrl_id: 11,
                slot: 2,
                version: "1.5.0",
                active_slot: 1,
                errors: 2,
                state: "downloading",
            },
            NvmeCtrlFwUpdateEntry {
                ctrl_id: 12,
                slot: 3,
                version: "1.5.1",
                active_slot: 2,
                errors: 5,
                state: "failed",
            },
        ]
    );
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeCtrlFwUpdateTable::parse("   \r\n\n\t\r\n").expect("blank input is empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.iter().count(), 0);

    let header_only =
        NvmeCtrlFwUpdateTable::parse("Ctrl  Slot  Version  ActiveSlot  Errors  State\n")
            .expect("header-only table is empty");
    assert!(header_only.is_empty());

    let no_header = NvmeCtrlFwUpdateTable::parse("7 2 2.0.0 1 0 downloading\n")
        .expect("headerless row should parse");
    assert_eq!(no_header.len(), 1);
    assert_eq!(no_header.find_by_ctrl_id(7).map(|e| e.slot), Some(2));
}

#[test]
fn lookups_and_counts_by_ctrl_id_slot_and_state() {
    let input = concat!(
        "Ctrl  Slot  Version  ActiveSlot  Errors  State\n",
        "10  1  1.4.0  1  0  committed\n",
        "10  2  1.5.0  1  1  downloading\n",
        "11  1  1.4.0  1  0  committed\n",
    );

    let table = NvmeCtrlFwUpdateTable::parse(input).expect("valid table should parse");

    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.slot), Some(1));
    assert_eq!(table.find_by_ctrl_id(99), None);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);

    assert_eq!(table.find_by_slot(2).map(|e| e.state), Some("downloading"));
    assert_eq!(table.find_by_slot(9), None);
    assert_eq!(table.count_by_slot(1), 2);
    assert_eq!(table.count_by_slot(2), 1);

    assert_eq!(table.find_by_state("committed").map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_state("offline"), None);
    assert_eq!(table.count_by_state("committed"), 2);
    assert_eq!(table.count_by_state("downloading"), 1);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let dup = concat!(
        "Ctrl  Slot  Version  ActiveSlot  Errors  State\n",
        "Ctrl  Slot  Version  ActiveSlot  Errors  State\n",
    );
    assert_eq!(NvmeCtrlFwUpdateTable::parse(dup), Err(Errno::Einval));

    let misplaced = concat!(
        "10  1  1.4.0  1  0  committed\n",
        "Ctrl  Slot  Version  ActiveSlot  Errors  State\n",
    );
    assert_eq!(NvmeCtrlFwUpdateTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let cases = [
        "10 1 1.4.0 1 0\n",
        "10 1 1.4.0 1 0 committed extra\n",
        "-1 1 1.4.0 1 0 committed\n",
        "+1 1 1.4.0 1 0 committed\n",
        "70000 1 1.4.0 1 0 committed\n",
        "10 256 1.4.0 1 0 committed\n",
        "10 1 1.4.0 256 0 committed\n",
        "10 1 1.4.0 1 -1 committed\n",
        "10 1 1.4.0 1 999999999999999999999 committed\n",
        "nope 1 1.4.0 1 0 committed\n",
    ];

    for case in cases {
        assert_eq!(
            NvmeCtrlFwUpdateTable::parse(case),
            Err(Errno::Einval),
            "expected Einval for {case:?}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} 1 1.0.0 1 0 committed\n"));
    }

    let table = NvmeCtrlFwUpdateTable::parse(&exact).expect("MAX_ENTRIES rows should fit");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(
        table
            .find_by_ctrl_id((MAX_ENTRIES - 1) as u16)
            .map(|e| e.state),
        Some("committed")
    );

    let mut overflow = exact;
    overflow.push_str("64 1 1.0.0 1 0 committed\n");
    assert_eq!(NvmeCtrlFwUpdateTable::parse(&overflow), Err(Errno::Eoverflow));
}
