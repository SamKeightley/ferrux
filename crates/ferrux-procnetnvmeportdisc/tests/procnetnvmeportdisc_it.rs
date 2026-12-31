use ferrux_procnetnvmeportdisc::{NvmePortDiscEntry, NvmePortDiscTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Port  SubNQN                                TrType  AdrFam  TrAddr         TrSvcId
1     nqn.2014-08.org.nvmexpress.discovery  tcp     ipv4    10.0.0.10      8009
2     nqn.2014-08.org.nvmexpress:subsys1    rdma    ipv6    fe80::1        4421
3     nqn.2014-08.org.nvmexpress:subsys2    loop    loop    none           0
";
    let table = NvmePortDiscTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmePortDiscEntry {
            port_id: 1,
            subnqn: "nqn.2014-08.org.nvmexpress.discovery",
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.0.0.10",
            trsvcid: 8009,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmePortDiscEntry {
            port_id: 2,
            subnqn: "nqn.2014-08.org.nvmexpress:subsys1",
            trtype: "rdma",
            adrfam: "ipv6",
            traddr: "fe80::1",
            trsvcid: 4421,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmePortDiscEntry {
            port_id: 3,
            subnqn: "nqn.2014-08.org.nvmexpress:subsys2",
            trtype: "loop",
            adrfam: "loop",
            traddr: "none",
            trsvcid: 0,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_port_id(2).map(|e| e.traddr),
        Some("fe80::1")
    );
    assert_eq!(table.find_by_port_id(99), None);

    assert_eq!(
        table
            .find_by_subnqn("nqn.2014-08.org.nvmexpress.discovery")
            .map(|e| e.trsvcid),
        Some(8009)
    );
    assert_eq!(table.find_by_subnqn("nqn.none"), None);

    assert_eq!(
        table.find_by_trtype("RDMA").map(|e| e.port_id),
        Some(2)
    );
    assert_eq!(table.find_by_trtype("fc"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n10\tdisc0\ttcp\tipv4\t192.168.1.5\t8009\r\n\r\n   11  sub1  rdma  ipv4  192.168.1.6  4421  \r\n";
    let table = NvmePortDiscTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_port_id(10),
        Some(NvmePortDiscEntry {
            port_id: 10,
            subnqn: "disc0",
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "192.168.1.5",
            trsvcid: 8009,
        })
    );
    assert_eq!(
        table.find_by_trtype("rdma"),
        Some(NvmePortDiscEntry {
            port_id: 11,
            subnqn: "sub1",
            trtype: "rdma",
            adrfam: "ipv4",
            traddr: "192.168.1.6",
            trsvcid: 4421,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmePortDiscTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_port_id(1), None);

    let blanks = NvmePortDiscTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only = NvmePortDiscTable::parse(
        "Port  SubNQN  TrType  AdrFam  TrAddr  TrSvcId\r\n\n",
    )
    .unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "1 disc0 tcp ipv4 10.0.0.1 8009";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.port_id, 1);
    assert_eq!(entry.subnqn, "disc0");
    assert_eq!(entry.trtype, "tcp");
    assert_eq!(entry.adrfam, "ipv4");
    assert_eq!(entry.traddr, "10.0.0.1");
    assert_eq!(entry.trsvcid, 8009);
    assert_eq!(entry.subnqn.as_ptr(), input.get(2..).unwrap().as_ptr());
    assert_eq!(entry.traddr.as_ptr(), input.get(17..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_tokens_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("1"), Err(Errno::Einval));
    assert_eq!(parse_line("1 disc0"), Err(Errno::Einval));
    assert_eq!(parse_line("1 disc0 tcp"), Err(Errno::Einval));
    assert_eq!(parse_line("1 disc0 tcp ipv4"), Err(Errno::Einval));
    assert_eq!(parse_line("1 disc0 tcp ipv4 10.0.0.1"), Err(Errno::Einval));
    assert_eq!(
        parse_line("1 disc0 tcp ipv4 10.0.0.1 8009 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("abc disc0 tcp ipv4 10.0.0.1 8009"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 disc0 tcp ipv4 10.0.0.1 70000"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 disc0 tcp ipv4 10.0.0.1 -1"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Port  SubNQN  TrType  AdrFam  TrAddr  TrSvcId
1 disc0 tcp ipv4 10.0.0.1 8009
badrow 2
";
    assert_eq!(NvmePortDiscTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Port  SubNQN  TrType  AdrFam  TrAddr  TrSvcId
Port  SubNQN  TrType  AdrFam  TrAddr  TrSvcId
1 disc0 tcp ipv4 10.0.0.1 8009
";
    assert_eq!(NvmePortDiscTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
1 disc0 tcp ipv4 10.0.0.1 8009
Port  SubNQN  TrType  AdrFam  TrAddr  TrSvcId
";
    assert_eq!(
        NvmePortDiscTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
