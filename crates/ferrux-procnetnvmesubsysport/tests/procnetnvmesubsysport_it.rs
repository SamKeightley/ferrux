use ferrux_procnetnvmesubsysport::{NvmeSubsysPortEntry, NvmeSubsysPortTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
SubNQN                                Port  TrType  AdrFam  TrAddr      State
nqn.2014-08.org.nvmexpress:subsys0    1     tcp     ipv4    10.0.0.10   enabled
nqn.2014-08.org.nvmexpress:subsys1    2     rdma    ipv6    fe80::1     enabled
nqn.2014-08.org.nvmexpress:subsys2    3     tcp     ipv4    10.0.0.20   disabled
";
    let table = NvmeSubsysPortTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeSubsysPortEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:subsys0",
            port_id: 1,
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.0.0.10",
            state: "enabled",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSubsysPortEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:subsys1",
            port_id: 2,
            trtype: "rdma",
            adrfam: "ipv6",
            traddr: "fe80::1",
            state: "enabled",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSubsysPortEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:subsys2",
            port_id: 3,
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.0.0.20",
            state: "disabled",
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table
            .find_by_subnqn("nqn.2014-08.org.nvmexpress:subsys2")
            .map(|e| e.port_id),
        Some(3)
    );
    assert_eq!(table.find_by_subnqn("nqn.none"), None);

    assert_eq!(
        table.find_by_port_id(2).map(|e| e.traddr),
        Some("fe80::1")
    );
    assert_eq!(table.find_by_port_id(99), None);

    assert_eq!(
        table.find_by_trtype("tcp").map(|e| e.port_id),
        Some(1)
    );
    assert_eq!(table.find_by_trtype("fc"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nsub0\t1\ttcp\tipv4\t10.1.0.1\tenabled\r\n\r\n   sub1  4  fc  fc  0x2100000000000001  disabled  \r\n";
    let table = NvmeSubsysPortTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_subnqn("sub0"),
        Some(NvmeSubsysPortEntry {
            subnqn: "sub0",
            port_id: 1,
            trtype: "tcp",
            adrfam: "ipv4",
            traddr: "10.1.0.1",
            state: "enabled",
        })
    );
    assert_eq!(
        table.find_by_trtype("fc"),
        Some(NvmeSubsysPortEntry {
            subnqn: "sub1",
            port_id: 4,
            trtype: "fc",
            adrfam: "fc",
            traddr: "0x2100000000000001",
            state: "disabled",
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeSubsysPortTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_subnqn("sub0"), None);

    let blanks = NvmeSubsysPortTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeSubsysPortTable::parse("SubNQN  Port  TrType  AdrFam  TrAddr  State\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "sub0 1 tcp ipv4 10.0.0.1 enabled";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.subnqn, "sub0");
    assert_eq!(entry.state, "enabled");
    assert_eq!(entry.subnqn.as_ptr(), input.as_ptr());
    assert_eq!(entry.state.as_ptr(), input.get(25..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 1"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 1 tcp"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 1 tcp ipv4"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 1 tcp ipv4 10.0.0.1"), Err(Errno::Einval));
    assert_eq!(
        parse_line("sub0 1 tcp ipv4 10.0.0.1 enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("sub0 abc tcp ipv4 10.0.0.1 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("sub0 -1 tcp ipv4 10.0.0.1 enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("sub0 65536 tcp ipv4 10.0.0.1 enabled"),
        Err(Errno::Einval)
    );

    let bad_table = "\
SubNQN  Port  TrType  AdrFam  TrAddr  State
sub0 1 tcp ipv4 10.0.0.1 enabled
badrow tcp
";
    assert_eq!(NvmeSubsysPortTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
SubNQN  Port  TrType  AdrFam  TrAddr  State
SubNQN  Port  TrType  AdrFam  TrAddr  State
sub0 1 tcp ipv4 10.0.0.1 enabled
";
    assert_eq!(NvmeSubsysPortTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
sub0 1 tcp ipv4 10.0.0.1 enabled
SubNQN  Port  TrType  AdrFam  TrAddr  State
";
    assert_eq!(
        NvmeSubsysPortTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
