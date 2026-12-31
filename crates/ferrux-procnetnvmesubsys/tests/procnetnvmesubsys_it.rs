use ferrux_procnetnvmesubsys::{NvmeSubsysEntry, NvmeSubsysTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
SubNQN                                Model     Serial     Firmware  Ports  State
nqn.2014-08.org.nvmexpress:subsys0    Linux     SN0001     5.15.0    2      live
nqn.2014-08.org.nvmexpress:subsys1    QEMU      SN0002     1.4.2     4      connecting
nqn.2014-08.org.nvmexpress:subsys2    SPDK      SN0003     2.0.1     1      dead
";
    let table = NvmeSubsysTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeSubsysEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:subsys0",
            model: "Linux",
            serial: "SN0001",
            firmware: "5.15.0",
            ports: 2,
            state: "live",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSubsysEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:subsys1",
            model: "QEMU",
            serial: "SN0002",
            firmware: "1.4.2",
            ports: 4,
            state: "connecting",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSubsysEntry {
            subnqn: "nqn.2014-08.org.nvmexpress:subsys2",
            model: "SPDK",
            serial: "SN0003",
            firmware: "2.0.1",
            ports: 1,
            state: "dead",
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table
            .find_by_subnqn("nqn.2014-08.org.nvmexpress:subsys1")
            .map(|e| e.firmware),
        Some("1.4.2")
    );
    assert_eq!(table.find_by_subnqn("nqn.none"), None);

    assert_eq!(
        table.find_by_serial("SN0003").map(|e| e.model),
        Some("SPDK")
    );
    assert_eq!(table.find_by_serial("SN9999"), None);

    assert_eq!(
        table.find_by_state("live").map(|e| e.ports),
        Some(2)
    );
    assert_eq!(table.find_by_state("deleting"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nsub0\tLinux\tS1\t1.0\t2\tlive\r\n\r\n   sub1  SPDK  S2  2.1  8  connecting  \r\n";
    let table = NvmeSubsysTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_subnqn("sub0"),
        Some(NvmeSubsysEntry {
            subnqn: "sub0",
            model: "Linux",
            serial: "S1",
            firmware: "1.0",
            ports: 2,
            state: "live",
        })
    );
    assert_eq!(
        table.find_by_serial("S2"),
        Some(NvmeSubsysEntry {
            subnqn: "sub1",
            model: "SPDK",
            serial: "S2",
            firmware: "2.1",
            ports: 8,
            state: "connecting",
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeSubsysTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_subnqn("sub0"), None);

    let blanks = NvmeSubsysTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeSubsysTable::parse("SubNQN  Model  Serial  Firmware  Ports  State\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "sub0 Linux S1 1.0 2 live";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.subnqn, "sub0");
    assert_eq!(entry.model, "Linux");
    assert_eq!(entry.serial, "S1");
    assert_eq!(entry.firmware, "1.0");
    assert_eq!(entry.ports, 2);
    assert_eq!(entry.state, "live");
    assert_eq!(entry.subnqn.as_ptr(), input.as_ptr());
    assert_eq!(entry.state.as_ptr(), input.get(20..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 Linux"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 Linux S1"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 Linux S1 1.0"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 Linux S1 1.0 2"), Err(Errno::Einval));
    assert_eq!(
        parse_line("sub0 Linux S1 1.0 2 live extra"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("sub0 Linux S1 1.0 abc live"), Err(Errno::Einval));
    assert_eq!(parse_line("sub0 Linux S1 1.0 -1 live"), Err(Errno::Einval));
    assert_eq!(
        parse_line("sub0 Linux S1 1.0 4294967296 live"),
        Err(Errno::Einval)
    );

    let bad_table = "\
SubNQN  Model  Serial  Firmware  Ports  State
sub0 Linux S1 1.0 2 live
badrow Linux
";
    assert_eq!(NvmeSubsysTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
SubNQN  Model  Serial  Firmware  Ports  State
SubNQN  Model  Serial  Firmware  Ports  State
sub0 Linux S1 1.0 2 live
";
    assert_eq!(NvmeSubsysTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
sub0 Linux S1 1.0 2 live
SubNQN  Model  Serial  Firmware  Ports  State
";
    assert_eq!(NvmeSubsysTable::parse(misplaced_header), Err(Errno::Einval));
}
