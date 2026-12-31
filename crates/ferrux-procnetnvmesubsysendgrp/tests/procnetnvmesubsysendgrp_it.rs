use ferrux_procnetnvmesubsysendgrp::{MAX_ENTRIES, NvmeSubsysEndGrpEntry, NvmeSubsysEndGrpTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "SubNQN                                Ctrl  EndGrpId  CapGB  WarnPct  State\r\n",
        "nqn.2024-01.org.ferrux:subsys0        10    1         4096   80       active\r\n",
        "\r\n",
        "nqn.2024-01.org.ferrux:subsys1        11    2         8192   100      readonly\r\n",
        "   \n",
    );

    let table = NvmeSubsysEndGrpTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmeSubsysEndGrpEntry {
            subnqn: "nqn.2024-01.org.ferrux:subsys0",
            ctrl_id: 10,
            endgrp_id: 1,
            cap_gb: 4096,
            warn_pct: 80,
            state: "active",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmeSubsysEndGrpEntry {
            subnqn: "nqn.2024-01.org.ferrux:subsys1",
            ctrl_id: 11,
            endgrp_id: 2,
            cap_gb: 8192,
            warn_pct: 100,
            state: "readonly",
        })
    );
    assert_eq!(table.get(2), None);
    assert_eq!(table.iter().count(), 2);
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeSubsysEndGrpTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmeSubsysEndGrpTable::parse("subnqn ctrl endgrpid capgb warnpct state\n")
            .expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "nqn.test:a 20 3 1024 0 active\nnqn.test:b 21 4 2048 90 warn\n";
    let table = NvmeSubsysEndGrpTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.cap_gb), Some(1024));
    assert_eq!(table.get(1).map(|e| e.warn_pct), Some(90));
}

#[test]
fn lookups_and_counts_by_subnqn_ctrl_id_and_state() {
    let input = concat!(
        "SubNQN       Ctrl  EndGrpId  CapGB  WarnPct  State\n",
        "nqn.test:a   10    1         1024   75       active\n",
        "nqn.test:a   11    2         2048   85       warn\n",
        "nqn.test:b   10    3         4096   80       active\n",
        "nqn.test:c   12    4         8192   95       readonly\n",
    );

    let table = NvmeSubsysEndGrpTable::parse(input).expect("valid table");

    assert_eq!(table.count_by_subnqn("nqn.test:a"), 2);
    assert_eq!(table.count_by_subnqn("nqn.test:b"), 1);
    assert_eq!(table.count_by_subnqn("nqn.test:z"), 0);
    assert_eq!(
        table.find_by_subnqn("nqn.test:a").map(|e| e.ctrl_id),
        Some(10)
    );
    assert_eq!(table.find_by_subnqn("nqn.test:z"), None);

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(12), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(
        table.find_by_ctrl_id(10).map(|e| e.subnqn),
        Some("nqn.test:a")
    );
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("warn"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(table.find_by_state("warn").map(|e| e.warn_pct), Some(85));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "SubNQN       Ctrl  EndGrpId  CapGB  WarnPct  State\n",
        "SubNQN       Ctrl  EndGrpId  CapGB  WarnPct  State\n",
        "nqn.test:a   10    1         1024   80       active\n",
    );
    assert_eq!(NvmeSubsysEndGrpTable::parse(duplicate), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.test:a   10    1         1024   80       active\n",
        "SubNQN       Ctrl  EndGrpId  CapGB  WarnPct  State\n",
    );
    assert_eq!(NvmeSubsysEndGrpTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_out_of_range_warn_pct() {
    let bad_rows = [
        "nqn.test:a 10 1 1024 80",
        "nqn.test:a 10 1 1024 80 active extra",
        "nqn.test:a ctrlX 1 1024 80 active",
        "nqn.test:a 10 grpX 1024 80 active",
        "nqn.test:a 10 1 -1 80 active",
        "nqn.test:a 10 1 1024 101 active",
        "nqn.test:a 10 1 1024 nope active",
        "nqn.test:a 65536 1 1024 80 active",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmeSubsysEndGrpTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.test:{i} {i} {i} 1024 80 active\n"));
    }

    let table = NvmeSubsysEndGrpTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.ctrl_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("nqn.test:64 64 64 1024 80 active\n");
    assert_eq!(
        NvmeSubsysEndGrpTable::parse(&overflow),
        Err(Errno::Eoverflow)
    );
}
