use ferrux_procnetnvmesubsyspel::{MAX_ENTRIES, NvmeSubsysPelEntry, NvmeSubsysPelTable};
use ferrux_types::Errno;

#[test]
fn parses_table_with_header_and_crlf() {
    let input = concat!(
        "  \r\n",
        "SubNQN                                Ctrl  Supported  MaxBytes  EventMask  State\r\n",
        "nqn.2024-01.org.ferrux:subsys0        10    true       1048576   0x1ff      enabled\r\n",
        "\r\n",
        "nqn.2024-01.org.ferrux:subsys1        11    0          0         0          disabled\r\n",
        "   \n",
    );

    let table = NvmeSubsysPelTable::parse(input).expect("valid table");
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());

    assert_eq!(
        table.get(0),
        Some(&NvmeSubsysPelEntry {
            subnqn: "nqn.2024-01.org.ferrux:subsys0",
            ctrl_id: 10,
            supported: true,
            max_bytes: 1_048_576,
            event_mask: 0x1ff,
            state: "enabled",
        })
    );
    assert_eq!(
        table.get(1),
        Some(&NvmeSubsysPelEntry {
            subnqn: "nqn.2024-01.org.ferrux:subsys1",
            ctrl_id: 11,
            supported: false,
            max_bytes: 0,
            event_mask: 0,
            state: "disabled",
        })
    );
    assert_eq!(table.get(2), None);
    assert_eq!(table.iter().count(), 2);
}

#[test]
fn parses_headerless_and_empty_tables() {
    let empty = NvmeSubsysPelTable::parse(" \r\n\n\t ").expect("empty ok");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), &[]);

    let header_only =
        NvmeSubsysPelTable::parse("subnqn ctrl supported maxbytes eventmask state\n")
            .expect("header ok");
    assert!(header_only.is_empty());

    let no_header = "nqn.test:a 20 YES 65536 255 active\nnqn.test:b 21 no 0 0X10 idle\n";
    let table = NvmeSubsysPelTable::parse(no_header).expect("headerless ok");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0).map(|e| e.supported), Some(true));
    assert_eq!(table.get(0).map(|e| e.event_mask), Some(255));
    assert_eq!(table.get(1).map(|e| e.event_mask), Some(0x10));
}

#[test]
fn lookups_and_counts_by_subnqn_ctrl_id_and_state() {
    let input = concat!(
        "SubNQN       Ctrl  Supported  MaxBytes  EventMask  State\n",
        "nqn.test:a   10    true       4096      0x0f       enabled\n",
        "nqn.test:a   11    1          8192      0xff       degraded\n",
        "nqn.test:b   10    yes        4096      15         enabled\n",
        "nqn.test:c   12    false      0         0          disabled\n",
    );

    let table = NvmeSubsysPelTable::parse(input).expect("valid table");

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

    assert_eq!(table.count_by_state("enabled"), 2);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("missing"), 0);
    assert_eq!(
        table.find_by_state("degraded").map(|e| e.event_mask),
        Some(0xff)
    );
    assert_eq!(table.find_by_state("missing"), None);
}

#[test]
fn rejects_duplicate_and_misplaced_headers() {
    let duplicate = concat!(
        "SubNQN       Ctrl  Supported  MaxBytes  EventMask  State\n",
        "SubNQN       Ctrl  Supported  MaxBytes  EventMask  State\n",
        "nqn.test:a   10    true       4096      0x0f       enabled\n",
    );
    assert_eq!(NvmeSubsysPelTable::parse(duplicate), Err(Errno::Einval));

    let misplaced = concat!(
        "nqn.test:a   10    true       4096      0x0f       enabled\n",
        "SubNQN       Ctrl  Supported  MaxBytes  EventMask  State\n",
    );
    assert_eq!(NvmeSubsysPelTable::parse(misplaced), Err(Errno::Einval));
}

#[test]
fn rejects_malformed_rows_and_bad_values() {
    let bad_rows = [
        "nqn.test:a 10 true 4096 0x0f",
        "nqn.test:a 10 true 4096 0x0f enabled extra",
        "nqn.test:a ctrlX true 4096 0x0f enabled",
        "nqn.test:a 10 maybe 4096 0x0f enabled",
        "nqn.test:a 10 true -1 0x0f enabled",
        "nqn.test:a 10 true 4096 0xZZ enabled",
        "nqn.test:a 10 true 4096 0x enabled",
        "nqn.test:a 65536 true 4096 0x0f enabled",
    ];

    for row in bad_rows {
        assert_eq!(
            NvmeSubsysPelTable::parse(row),
            Err(Errno::Einval),
            "expected Einval for row: {row}"
        );
    }
}

#[test]
fn enforces_fixed_capacity_limit() {
    let mut exact = String::new();
    for i in 0..MAX_ENTRIES {
        exact.push_str(&format!("nqn.test:{i} {i} true 4096 0x01 enabled\n"));
    }

    let table = NvmeSubsysPelTable::parse(&exact).expect("exact capacity ok");
    assert_eq!(table.len(), MAX_ENTRIES);
    assert_eq!(table.get(MAX_ENTRIES - 1).map(|e| e.ctrl_id), Some(63));

    let mut overflow = exact;
    overflow.push_str("nqn.test:64 64 true 4096 0x01 enabled\n");
    assert_eq!(NvmeSubsysPelTable::parse(&overflow), Err(Errno::Eoverflow));
}
