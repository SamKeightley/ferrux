use ferrux_procnetnvmehostsubsys::{NvmeHostSubsysEntry, NvmeHostSubsysTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
HostNQN                                SubNQN                              AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay
nqn.2014-08.org.nvmexpress:uuid:host0  nqn.2014-08.org.nvmexpress:subsys0  0         key0       600          10
nqn.2014-08.org.nvmexpress:uuid:host1  nqn.2014-08.org.nvmexpress:subsys1  true      none       -1           5
nqn.2014-08.org.nvmexpress:uuid:host2  nqn.2014-08.org.nvmexpress:subsys2  no        key2       300          20
";
    let table = NvmeHostSubsysTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeHostSubsysEntry {
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host0",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys0",
            allowed_any: false,
            dhchap_key: "key0",
            ctrl_loss_tmo: 600,
            reconnect_delay: 10,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeHostSubsysEntry {
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host1",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys1",
            allowed_any: true,
            dhchap_key: "none",
            ctrl_loss_tmo: -1,
            reconnect_delay: 5,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeHostSubsysEntry {
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host2",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys2",
            allowed_any: false,
            dhchap_key: "key2",
            ctrl_loss_tmo: 300,
            reconnect_delay: 20,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table
            .find_by_hostnqn("nqn.2014-08.org.nvmexpress:uuid:host2")
            .map(|e| e.reconnect_delay),
        Some(20)
    );
    assert_eq!(table.find_by_hostnqn("nqn.none"), None);

    assert_eq!(
        table
            .find_by_subnqn("nqn.2014-08.org.nvmexpress:subsys1")
            .map(|e| e.ctrl_loss_tmo),
        Some(-1)
    );
    assert_eq!(table.find_by_subnqn("nqn.none"), None);

    assert_eq!(
        table.find_by_allowed_any(true).map(|e| e.dhchap_key),
        Some("none")
    );
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nhost0\tsub0\t1\tkey0\t600\t10\r\n\r\n   host1  sub1  false  none  300  15  \r\n";
    let table = NvmeHostSubsysTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_allowed_any(true),
        Some(NvmeHostSubsysEntry {
            hostnqn: "host0",
            subnqn: "sub0",
            allowed_any: true,
            dhchap_key: "key0",
            ctrl_loss_tmo: 600,
            reconnect_delay: 10,
        })
    );
    assert_eq!(
        table.find_by_allowed_any(false),
        Some(NvmeHostSubsysEntry {
            hostnqn: "host1",
            subnqn: "sub1",
            allowed_any: false,
            dhchap_key: "none",
            ctrl_loss_tmo: 300,
            reconnect_delay: 15,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeHostSubsysTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_hostnqn("host0"), None);

    let blanks = NvmeHostSubsysTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only = NvmeHostSubsysTable::parse(
        "HostNQN  SubNQN  AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay\r\n\n",
    )
    .unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "host0 sub0 yes key0 600 10";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.hostnqn, "host0");
    assert_eq!(entry.subnqn, "sub0");
    assert!(entry.allowed_any);
    assert_eq!(entry.dhchap_key, "key0");
    assert_eq!(entry.hostnqn.as_ptr(), input.as_ptr());
    assert_eq!(entry.dhchap_key.as_ptr(), input.get(15..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_tokens_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("host0"), Err(Errno::Einval));
    assert_eq!(parse_line("host0 sub0"), Err(Errno::Einval));
    assert_eq!(parse_line("host0 sub0 1"), Err(Errno::Einval));
    assert_eq!(parse_line("host0 sub0 1 key0"), Err(Errno::Einval));
    assert_eq!(parse_line("host0 sub0 1 key0 600"), Err(Errno::Einval));
    assert_eq!(
        parse_line("host0 sub0 1 key0 600 10 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("host0 sub0 maybe key0 600 10"), Err(Errno::Einval));
    assert_eq!(parse_line("host0 sub0 1 key0 abc 10"), Err(Errno::Einval));
    assert_eq!(parse_line("host0 sub0 1 key0 600 -1"), Err(Errno::Einval));

    let bad_table = "\
HostNQN  SubNQN  AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay
host0 sub0 1 key0 600 10
badrow sub1
";
    assert_eq!(NvmeHostSubsysTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
HostNQN  SubNQN  AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay
HostNQN  SubNQN  AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay
host0 sub0 1 key0 600 10
";
    assert_eq!(NvmeHostSubsysTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
host0 sub0 1 key0 600 10
HostNQN  SubNQN  AllowAny  DHCHAPKey  CtrlLossTmo  ReconnectDelay
";
    assert_eq!(
        NvmeHostSubsysTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
