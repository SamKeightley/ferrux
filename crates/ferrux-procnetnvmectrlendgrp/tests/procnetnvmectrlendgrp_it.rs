use ferrux_procnetnvmectrlendgrp::{MAX_ENTRIES, NvmeCtrlEndGrpEntry, NvmeCtrlEndGrpTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State\r\n",
        "10    1         12       100            0            healthy\r\n",
        "\r\n",
        "11    2         100      0              7            critical\r\n",
        "   \n",
    );

    let table = NvmeCtrlEndGrpTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmeCtrlEndGrpEntry {
            ctrl_id: 10,
            endgrp_id: 1,
            pct_used: 12,
            avail_spare_pct: 100,
            media_errors: 0,
            state: "healthy",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmeCtrlEndGrpEntry {
            ctrl_id: 11,
            endgrp_id: 2,
            pct_used: 100,
            avail_spare_pct: 0,
            media_errors: 7,
            state: "critical",
        })
    );
    assert_eq!(table.get(2), None);
    assert_eq!(table.iter().count(), 2);
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeCtrlEndGrpTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmeCtrlEndGrpTable::parse("ctrl endgrpid pctused availsparepct mediaerrors state\n")
            .expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "20 3 0 100 0 healthy\n21 4 85 15 2 warn\n";
    let table = NvmeCtrlEndGrpTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.ctrl_id), Some(20));
    assert_eq!(table.get(1).map(|e| e.media_errors), Some(2));
}

#[test]
fn lookups_and_counts_by_ctrl_id_endgrp_id_and_state() {
    let input = concat!(
        "Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State\n",
        "10    1         10       95             0            healthy\n",
        "10    2         80       20             3            warn\n",
        "11    1         25       90             0            healthy\n",
        "12    3         99       5              12           critical\n",
    );

    let table = NvmeCtrlEndGrpTable::parse(input).expect("valid table");

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.endgrp_id), Some(1));
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.count_by_endgrp_id(1), 2);
    assert_eq!(table.count_by_endgrp_id(3), 1);
    assert_eq!(table.count_by_endgrp_id(42), 0);
    assert_eq!(table.find_by_endgrp_id(3).map(|e| e.ctrl_id), Some(12));
    assert_eq!(table.find_by_endgrp_id(42), None);

    assert_eq!(table.count_by_state("healthy"), 2);
    assert_eq!(table.count_by_state("warn"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(table.find_by_state("warn").map(|e| e.pct_used), Some(80));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State\n",
        "Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State\n",
        "10    1         10       95             0            healthy\n",
    );
    assert_eq!(NvmeCtrlEndGrpTable::parse(duplicate), Err(Errno::Einval));

    let misplaced = concat!(
        "10    1         10       95             0            healthy\n",
        "Ctrl  EndGrpId  PctUsed  AvailSparePct  MediaErrors  State\n",
    );
    assert_eq!(NvmeCtrlEndGrpTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_out_of_range_percentages() {
    let bad_rows = [
        "10 1 10 95 0",
        "10 1 10 95 0 healthy extra",
        "ctrlX 1 10 95 0 healthy",
        "10 grpX 10 95 0 healthy",
        "10 1 101 95 0 healthy",
        "10 1 10 101 0 healthy",
        "10 1 -1 95 0 healthy",
        "10 1 10 95 nope healthy",
        "65536 1 10 95 0 healthy",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmeCtrlEndGrpTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} 10 90 0 healthy\n"));
    }

    let table = NvmeCtrlEndGrpTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.ctrl_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("64 64 10 90 0 healthy\n");
    assert_eq!(NvmeCtrlEndGrpTable::parse(&overflow), Err(Errno::Eoverflow));
}
