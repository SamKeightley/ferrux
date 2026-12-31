use ferrux_procnetnvmehostpel::{MAX_ENTRIES, NvmeHostPelEntry, NvmeHostPelTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "HostNQN                               Ctrl  TotalEvents  SeqNum  LogBytes  State\r\n",
        "nqn.2024-01.org.ferrux:host0          10    128          42      65536     ready\r\n",
        "\r\n",
        "nqn.2024-01.org.ferrux:host1          11    256          43      131072    streaming\r\n",
        "   \n",
    );

    let table = NvmeHostPelTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmeHostPelEntry {
            hostnqn: "nqn.2024-01.org.ferrux:host0",
            ctrl_id: 10,
            total_events: 128,
            seq_num: 42,
            log_bytes: 65_536,
            state: "ready",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmeHostPelEntry {
            hostnqn: "nqn.2024-01.org.ferrux:host1",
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
    let empty = NvmeHostPelTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmeHostPelTable::parse("hostnqn ctrl totalevents seqnum logbytes state\n")
            .expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "nqn.test:h0 20 5 100 4096 idle\nnqn.test:h1 21 9 101 8192 error\n";
    let table = NvmeHostPelTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.total_events), Some(5));
    assert_eq!(table.get(1).map(|e| e.state), Some("error"));
}

#[test]
fn lookups_and_counts_by_hostnqn_ctrl_id_and_state() {
    let input = concat!(
        "HostNQN      Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
        "nqn.test:h0  10    10           1       1024      ready\n",
        "nqn.test:h0  11    20           2       2048      streaming\n",
        "nqn.test:h1  10    30           3       4096      ready\n",
        "nqn.test:h2  12    40           4       8192      idle\n",
    );

    let table = NvmeHostPelTable::parse(input).expect("valid table");

    assert_eq!(table.count_by_hostnqn("nqn.test:h0"), 2);
    assert_eq!(table.count_by_hostnqn("nqn.test:h1"), 1);
    assert_eq!(table.count_by_hostnqn("nqn.test:z"), 0);
    assert_eq!(
        table.find_by_hostnqn("nqn.test:h0").map(|e| e.ctrl_id),
        Some(10)
    );
    assert_eq!(table.find_by_hostnqn("nqn.test:z"), None);

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(12), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(
        table.find_by_ctrl_id(10).map(|e| e.hostnqn),
        Some("nqn.test:h0")
    );
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.count_by_state("ready"), 2);
    assert_eq!(table.count_by_state("streaming"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(table.find_by_state("streaming").map(|e| e.seq_num), Some(2));
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "HostNQN      Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
        "HostNQN      Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
        "nqn.test:h0  10    10           1       1024      ready\n",
    );
    assert_eq!(NvmeHostPelTable::parse(duplicate), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.test:h0  10    10           1       1024      ready\n",
        "HostNQN      Ctrl  TotalEvents  SeqNum  LogBytes  State\n",
    );
    assert_eq!(NvmeHostPelTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let bad_rows = [
        "nqn.test:h0 10 10 1 1024",
        "nqn.test:h0 10 10 1 1024 ready extra",
        "nqn.test:h0 ctrlX 10 1 1024 ready",
        "nqn.test:h0 10 -1 1 1024 ready",
        "nqn.test:h0 10 10 nope 1024 ready",
        "nqn.test:h0 10 10 1 nope ready",
        "nqn.test:h0 65536 10 1 1024 ready",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmeHostPelTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.test:h{i} {i} {i} {i} 4096 ready\n"));
    }

    let table = NvmeHostPelTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.ctrl_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("nqn.test:h64 64 64 64 4096 ready\n");
    assert_eq!(NvmeHostPelTable::parse(&overflow), Err(Errno::Eoverflow));
}
