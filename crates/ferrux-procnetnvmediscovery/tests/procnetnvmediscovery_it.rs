use ferrux_procnetnvmediscovery::{NvmeDiscoveryEntry, NvmeDiscoveryTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
TrType  AdrFam  TrAddr       TrSvcID  SubNQN                                 SubType
tcp     ipv4    10.0.0.10    4420     nqn.2014-08.org.nvmexpress:subsys0     nvm
rdma    ipv6    fe80::1      4420     nqn.2014-08.org.nvmexpress:subsys1     nvm
tcp     ipv4    10.0.0.20    8009     nqn.2014-08.org.nvmexpress.discovery   discovery
";
    let table = NvmeDiscoveryTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeDiscoveryEntry {
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.0.0.10",
            trsvcid: "4420",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys0",
            subtype: "nvm",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeDiscoveryEntry {
            trtype: "rdma",
            adrfam: "ipv6",
            traddr: "fe80::1",
            trsvcid: "4420",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys1",
            subtype: "nvm",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeDiscoveryEntry {
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.0.0.20",
            trsvcid: "8009",
            subnqn: "nqn.2014-08.org.nvmexpress.discovery",
            subtype: "discovery",
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table
            .find_by_subnqn("nqn.2014-08.org.nvmexpress.discovery")
            .map(|e| e.trsvcid),
        Some("8009")
    );
    assert_eq!(table.find_by_subnqn("nqn.none"), None);

    assert_eq!(
        table.find_by_traddr("fe80::1").map(|e| e.trtype),
        Some("rdma")
    );
    assert_eq!(table.find_by_traddr("192.0.2.1"), None);

    assert_eq!(
        table.find_by_trtype("tcp").map(|e| e.traddr),
        Some("10.0.0.10")
    );
    assert_eq!(table.find_by_trtype("fc"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\ntcp\tipv4\t10.1.0.1\t4420\tsub0\tnvm\r\n\r\n   fc  fc  0x2100000000000001  none  sub1  current  \r\n";
    let table = NvmeDiscoveryTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_subnqn("sub0"),
        Some(NvmeDiscoveryEntry {
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.1.0.1",
            trsvcid: "4420",
            subnqn: "sub0",
            subtype: "nvm",
        })
    );
    assert_eq!(
        table.find_by_trtype("fc"),
        Some(NvmeDiscoveryEntry {
            trtype: "fc",
            adrfam: "fc",
            traddr: "0x2100000000000001",
            trsvcid: "none",
            subnqn: "sub1",
            subtype: "current",
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeDiscoveryTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_subnqn("sub0"), None);

    let blanks = NvmeDiscoveryTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeDiscoveryTable::parse("TrType  AdrFam  TrAddr  TrSvcID  SubNQN  SubType\r\n\n")
            .unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "tcp ipv4 10.0.0.1 4420 sub0 nvm";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.trtype, "tcp");
    assert_eq!(entry.adrfam, "ipv4");
    assert_eq!(entry.traddr, "10.0.0.1");
    assert_eq!(entry.trsvcid, "4420");
    assert_eq!(entry.subnqn, "sub0");
    assert_eq!(entry.subtype, "nvm");
    assert_eq!(entry.trtype.as_ptr(), input.as_ptr());
    assert_eq!(entry.subtype.as_ptr(), input.get(28..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("tcp"), Err(Errno::Einval));
    assert_eq!(parse_line("tcp ipv4"), Err(Errno::Einval));
    assert_eq!(parse_line("tcp ipv4 10.0.0.1"), Err(Errno::Einval));
    assert_eq!(parse_line("tcp ipv4 10.0.0.1 4420"), Err(Errno::Einval));
    assert_eq!(
        parse_line("tcp ipv4 10.0.0.1 4420 sub0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("tcp ipv4 10.0.0.1 4420 sub0 nvm extra"),
        Err(Errno::Einval)
    );

    let bad_table = "\
TrType  AdrFam  TrAddr  TrSvcID  SubNQN  SubType
tcp ipv4 10.0.0.1 4420 sub0 nvm
badrow ipv4
";
    assert_eq!(NvmeDiscoveryTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
TrType  AdrFam  TrAddr  TrSvcID  SubNQN  SubType
TrType  AdrFam  TrAddr  TrSvcID  SubNQN  SubType
tcp ipv4 10.0.0.1 4420 sub0 nvm
";
    assert_eq!(NvmeDiscoveryTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
tcp ipv4 10.0.0.1 4420 sub0 nvm
TrType  AdrFam  TrAddr  TrSvcID  SubNQN  SubType
";
    assert_eq!(
        NvmeDiscoveryTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
