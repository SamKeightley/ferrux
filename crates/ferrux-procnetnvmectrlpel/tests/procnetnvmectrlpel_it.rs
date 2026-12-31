use ferrux_procnetnvmectrlpel::{MAX_ENTRIES, NvmeCtrlPelEntry, NvmeCtrlPelTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State\r\n",
        "10    128          42      65536     true       ready\r\n",
        "\r\n",
        "11    256          43      131072    NO         idle\r\n",
        "   \n",
    );

    let table = NvmeCtrlPelTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmeCtrlPelEntry {
            ctrl_id: 10,
            total_events: 128,
            seq_num: 42,
            log_bytes: 65_536,
            context_active: true,
            state: "ready",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmeCtrlPelEntry {
            ctrl_id: 11,
            total_events: 256,
            seq_num: 43,
            log_bytes: 131_072,
            context_active: false,
            state: "idle",
        })
    );
    assert_eq!(table.get(2), None);
    assert_eq!(table.iter().count(), 2);
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeCtrlPelTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmeCtrlPelTable::parse("ctrl totalevents seqnum logbytes ctxactive state\n")
            .expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "20 5 100 4096 1 active\n21 9 101 8192 false error\n";
    let table = NvmeCtrlPelTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.context_active), Some(true));
    assert_eq!(table.get(1).map(|e| e.context_active), Some(false));
}

#[test]
fn lookups_and_counts_by_ctrl_id_context_active_and_state() {
    let input = concat!(
        "Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State\n",
        "10    10           1       1024      yes        ready\n",
        "10    20           2       2048      1          streaming\n",
        "11    30           3       4096      0          ready\n",
        "12    40           4       8192      false      idle\n",
    );

    let table = NvmeCtrlPelTable::parse(input).expect("valid table");

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(11), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.seq_num), Some(1));
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.count_by_context_active(true), 2);
    assert_eq!(table.count_by_context_active(false), 2);
    assert_eq!(
        table.find_by_context_active(false).map(|e| e.ctrl_id),
        Some(11)
    );

    assert_eq!(table.count_by_state("ready"), 2);
    assert_eq!(table.count_by_state("streaming"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(table.find_by_state("streaming").map(|e| e.seq_num), Some(2));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State\n",
        "Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State\n",
        "10    10           1       1024      true       ready\n",
    );
    assert_eq!(NvmeCtrlPelTable::parse(duplicate), Err(Errno::Einval));

    let misplaced = concat!(
        "10    10           1       1024      true       ready\n",
        "Ctrl  TotalEvents  SeqNum  LogBytes  CtxActive  State\n",
    );
    assert_eq!(NvmeCtrlPelTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let bad_rows = [
        "10 10 1 1024 true",
        "10 10 1 1024 true ready extra",
        "ctrlX 10 1 1024 true ready",
        "10 -1 1 1024 true ready",
        "10 10 nope 1024 true ready",
        "10 10 1 nope true ready",
        "10 10 1 1024 maybe ready",
        "65536 10 1 1024 true ready",
        "10 10 1 1024 2 ready",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmeCtrlPelTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {i} {i} 4096 true ready\n"));
    }

    let table = NvmeCtrlPelTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.ctrl_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("64 64 64 4096 true ready\n");
    assert_eq!(NvmeCtrlPelTable::parse(&overflow), Err(Errno::Eoverflow));
}