use ferrux_procnetnvmefc::{NvmeFcEntry, NvmeFcTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_controller_table_with_header_and_lookups() {
    let input = "\
Ctrl   WWNN                WWPN                SubNQN                              State       Queues
nvme0  0x2000000000000001  0x2100000000000001  nqn.2014-08.org.nvmexpress:subsys0  live        8
nvme1  0x2000000000000002  0x2100000000000002  nqn.2014-08.org.nvmexpress:subsys1  connecting  4
nvme2  0x2000000000000002  0x2100000000000003  nqn.2014-08.org.nvmexpress:subsys2  resetting   16
";
    let table = NvmeFcTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeFcEntry {
            ctrl_id: "nvme0",
            wwnn: "0x2000000000000001",
            wwpn: "0x2100000000000001",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys0",
            state: "live",
            queue_count: 8,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeFcEntry {
            ctrl_id: "nvme1",
            wwnn: "0x2000000000000002",
            wwpn: "0x2100000000000002",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys1",
            state: "connecting",
            queue_count: 4,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeFcEntry {
            ctrl_id: "nvme2",
            wwnn: "0x2000000000000002",
            wwpn: "0x2100000000000003",
            subnqn: "nqn.2014-08.org.nvmexpress:subsys2",
            state: "resetting",
            queue_count: 16,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_ctrl_id("nvme1").map(|e| e.queue_count),
        Some(4)
    );
    assert_eq!(table.find_by_ctrl_id("nvme9"), None);

    assert_eq!(
        table.find_by_wwnn("0x2000000000000002").map(|e| e.ctrl_id),
        Some("nvme1")
    );
    assert_eq!(table.find_by_wwnn("0x0"), None);

    assert_eq!(
        table.find_by_wwpn("0x2100000000000003").map(|e| e.state),
        Some("resetting")
    );
    assert_eq!(table.find_by_wwpn("0x0"), None);

    assert_eq!(
        table
            .find_by_subnqn("nqn.2014-08.org.nvmexpress:subsys0")
            .map(|e| e.ctrl_id),
        Some("nvme0")
    );
    assert_eq!(table.find_by_subnqn("nqn.none"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nnvme0\twwnn0\twwpn0\tsub0\tlive\t12\r\n\r\n   nvme1  wwnn1  wwpn1  sub1  deleting  0  \r\n";
    let table = NvmeFcTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_ctrl_id("nvme0"),
        Some(NvmeFcEntry {
            ctrl_id: "nvme0",
            wwnn: "wwnn0",
            wwpn: "wwpn0",
            subnqn: "sub0",
            state: "live",
            queue_count: 12,
        })
    );
    assert_eq!(
        table.find_by_wwpn("wwpn1"),
        Some(NvmeFcEntry {
            ctrl_id: "nvme1",
            wwnn: "wwnn1",
            wwpn: "wwpn1",
            subnqn: "sub1",
            state: "deleting",
            queue_count: 0,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeFcTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_ctrl_id("nvme0"), None);

    let blanks = NvmeFcTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeFcTable::parse("Ctrl  WWNN  WWPN  SubNQN  State  Queues\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "nvme0 wwnn0 wwpn0 sub0 live 8";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.ctrl_id, "nvme0");
    assert_eq!(entry.wwnn, "wwnn0");
    assert_eq!(entry.wwpn, "wwpn0");
    assert_eq!(entry.subnqn, "sub0");
    assert_eq!(entry.state, "live");
    assert_eq!(entry.ctrl_id.as_ptr(), input.as_ptr());
    assert_eq!(entry.wwnn.as_ptr(), input.get(6..).unwrap().as_ptr());
    assert_eq!(entry.wwpn.as_ptr(), input.get(12..).unwrap().as_ptr());
    assert_eq!(entry.subnqn.as_ptr(), input.get(18..).unwrap().as_ptr());
    assert_eq!(entry.state.as_ptr(), input.get(23..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 wwnn0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 wwnn0 wwpn0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 wwnn0 wwpn0 sub0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 wwnn0 wwpn0 sub0 live"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 wwnn0 wwpn0 sub0 live 8 extra"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Ctrl  WWNN  WWPN  SubNQN  State  Queues
nvme0 wwnn0 wwpn0 sub0 live 8
badrow wwnn1 wwpn1
";
    assert_eq!(NvmeFcTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_invalid_integers_and_overflow() {
    assert_eq!(
        parse_line("nvme0 wwnn0 wwpn0 sub0 live -1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 wwnn0 wwpn0 sub0 live +1"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 wwnn0 wwpn0 sub0 live abc"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 wwnn0 wwpn0 sub0 live 4294967296"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 wwnn0 wwpn0 sub0 live 4294967295"),
        Ok(NvmeFcEntry {
            ctrl_id: "nvme0",
            wwnn: "wwnn0",
            wwpn: "wwpn0",
            subnqn: "sub0",
            state: "live",
            queue_count: u32::MAX,
        })
    );
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Ctrl  WWNN  WWPN  SubNQN  State  Queues
Ctrl  WWNN  WWPN  SubNQN  State  Queues
nvme0 wwnn0 wwpn0 sub0 live 8
";
    assert_eq!(NvmeFcTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
nvme0 wwnn0 wwpn0 sub0 live 8
Ctrl  WWNN  WWPN  SubNQN  State  Queues
";
    assert_eq!(NvmeFcTable::parse(misplaced_header), Err(Errno::Einval));
}
