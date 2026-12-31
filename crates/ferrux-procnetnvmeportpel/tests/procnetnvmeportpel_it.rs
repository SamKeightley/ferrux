use ferrux_procnetnvmeportpel::{MAX_ENTRIES, NvmePortPelEntry, NvmePortPelTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "Port  Ctrl  TotalEvents  SeqNum  LogBytes  State\r\n",
        "1     10    128          42      65536     ready\r\n",
        "\r\n",
        "2     11    256          43      131072    streaming\r\n",
        "   \n",
    );

    let table = NvmePortPelTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmePortPelEntry {
            port_id: 1,
            ctrl_id: 10,
            total_events: 128,
            seq_num: 42,
            log_bytes: 65_536,
            state: "ready",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmePortPelEntry {
            port_id: 2,
            ctrl_id: 11,
            total_events: 256,
            seq_num: 43,
            log_bytes: 131_072,
            state: "streaming",
        })
    );
    assert_eq!(table.get(2), None);
    assert_eq!(table.iter().count(), 2);
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmePortPelTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmePortPelTable::parse("port ctrl totalevents seqnum logbytes state\n").expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "5 20 9 100 4096 idle\n6 21 12 101 8192 error\n";
    let table = NvmePortPelTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.port_id), Some(5));
    assert_eq!(table.get(1).map(|e| e.state), Some("error"));
}

#[test]
fn lookups_and_counts_by_port_id_ctrl_id_and_state() {
    let input = concat!(
        "Port  Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
        "1     10    10           1       1024      ready\n",
        "1     11    20           2       2048      streaming\n",
        "2     10    30           3       4096      ready\n",
        "3     12    40           4       8192      idle\n",
    );

    let table = NvmePortPelTable::parse(input).expect("valid table");

    assert_eq!(table.count_by_port_id(1), 2);
    assert_eq!(table.count_by_port_id(2), 1);
    assert_eq!(table.count_by_port_id(99), 0);
    assert_eq!(table.find_by_port_id(1).map(|e| e.ctrl_id), Some(10));
    assert_eq!(table.find_by_port_id(99), None);

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(12), 1);
    assert_eq!(table.count_by_ctrl_id(42), 0);
    assert_eq!(table.find_by_ctrl_id(10).map(|e| e.port_id), Some(1));
    assert_eq!(table.find_by_ctrl_id(42), None);

    assert_eq!(table.count_by_state("ready"), 2);
    assert_eq!(table.count_by_state("streaming"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(table.find_by_state("streaming").map(|e| e.seq_num), Some(2));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "Port  Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
        "Port  Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
        "1     10    10           1       1024      ready\n",
    );
    assert_eq!(NvmePortPelTable::parse(duplicate), Err(Errno::Einval));

    let misplaced = concat!(
        "1     10    10           1       1024      ready\n",
        "Port  Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
    );
    assert_eq!(NvmePortPelTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let bad_rows = [
        "1 10 10 1 1024",
        "1 10 10 1 1024 ready extra",
        "portX 10 10 1 1024 ready",
        "1 ctrlX 10 1 1024 ready",
        "1 10 -1 1 1024 ready",
        "1 10 10 nope 1024 ready",
        "1 10 10 1 nope ready",
        "65536 10 10 1 1024 ready",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmePortPelTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("{i} {} {i} {i} 4096 ready\n", i + 10));
    }

    let table = NvmePortPelTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.port_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("64 74 64 64 4096 ready\n");
    assert_eq!(NvmePortPelTable::parse(&overflow), Err(Errno::Eoverflow));
}
