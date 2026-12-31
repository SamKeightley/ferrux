use ferrux_procnetnvmediscport::{NvmeDiscPortEntry, NvmeDiscPortTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Port  TrType  AdrFam  TrAddr         TrSvcId  GenCtr
1     tcp     ipv4    10.0.0.10      8009     12
2     rdma    ipv6    fe80::1        4420     42
3     loop    loop    none           0        1
";
    let table = NvmeDiscPortTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeDiscPortEntry {
            port_id: 1,
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.0.0.10",
            trsvcid: 8009,
            genctr: 12,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeDiscPortEntry {
            port_id: 2,
            trtype: "rdma",
            adrfam: "ipv6",
            traddr: "fe80::1",
            trsvcid: 4420,
            genctr: 42,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeDiscPortEntry {
            port_id: 3,
            trtype: "loop",
            adrfam: "loop",
            traddr: "none",
            trsvcid: 0,
            genctr: 1,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_port_id(2).map(|e| e.genctr),
        Some(42)
    );
    assert_eq!(table.find_by_port_id(99), None);

    assert_eq!(
        table.find_by_trtype("RDMA").map(|e| e.trsvcid),
        Some(4420)
    );
    assert_eq!(table.find_by_trtype("fc"), None);

    assert_eq!(
        table.find_by_traddr("10.0.0.10").map(|e| e.port_id),
        Some(1)
    );
    assert_eq!(table.find_by_traddr("192.0.2.99"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n10\ttcp\tipv4\t192.168.1.5\t8009\t7\r\n\r\n   11  rdma  ipv4  192.168.1.6  4420  9  \r\n";
    let table = NvmeDiscPortTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_port_id(10),
        Some(NvmeDiscPortEntry {
            port_id: 10,
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "192.168.1.5",
            trsvcid: 8009,
            genctr: 7,
        })
    );
    assert_eq!(
        table.find_by_traddr("192.168.1.6"),
        Some(NvmeDiscPortEntry {
            port_id: 11,
            trtype: "rdma",
            adrfam: "ipv4",
            traddr: "192.168.1.6",
            trsvcid: 4420,
            genctr: 9,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeDiscPortTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_port_id(1), None);

    let blanks = NvmeDiscPortTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only = NvmeDiscPortTable::parse(
        "Port  TrType  AdrFam  TrAddr  TrSvcId  GenCtr\r\n\n",
    )
    .unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "1 tcp ipv4 10.0.0.1 8009 5";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.port_id, 1);
    assert_eq!(entry.trtype, "tcp");
    assert_eq!(entry.adrfam, "ipv4");
    assert_eq!(entry.traddr, "10.0.0.1");
    assert_eq!(entry.trsvcid, 8009);
    assert_eq!(entry.genctr, 5);
    assert_eq!(entry.trtype.as_ptr(), input.get(2..).unwrap().as_ptr());
    assert_eq!(entry.traddr.as_ptr(), input.get(11..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_tokens_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("1"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp ipv4"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp ipv4 10.0.0.1"), Err(Errno::Einval));
    assert_eq!(parse_line("1 tcp ipv4 10.0.0.1 8009"), Err(Errno::Einval));
    assert_eq!(
        parse_line("1 tcp ipv4 10.0.0.1 8009 5 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("abc tcp ipv4 10.0.0.1 8009 5"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp ipv4 10.0.0.1 70000 5"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp ipv4 10.0.0.1 8009 -1"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Port  TrType  AdrFam  TrAddr  TrSvcId  GenCtr
1 tcp ipv4 10.0.0.1 8009 5
badrow 2
";
    assert_eq!(NvmeDiscPortTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Port  TrType  AdrFam  TrAddr  TrSvcId  GenCtr
Port  TrType  AdrFam  TrAddr  TrSvcId  GenCtr
1 tcp ipv4 10.0.0.1 8009 5
";
    assert_eq!(NvmeDiscPortTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
1 tcp ipv4 10.0.0.1 8009 5
Port  TrType  AdrFam  TrAddr  TrSvcId  GenCtr
";
    assert_eq!(
        NvmeDiscPortTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
