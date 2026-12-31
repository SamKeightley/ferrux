use ferrux_procnetnvmeana::{NvmeAnaEntry, NvmeAnaTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Ctrl   ANAGroup  State          NSIDs
nvme0  1         optimized      4
nvme1  1         non-optimized  4
nvme2  2         inaccessible   0
";
    let table = NvmeAnaTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeAnaEntry {
            ctrl_id: "nvme0",
            ana_group: 1,
            state: "optimized",
            nsid_count: 4,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeAnaEntry {
            ctrl_id: "nvme1",
            ana_group: 1,
            state: "non-optimized",
            nsid_count: 4,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeAnaEntry {
            ctrl_id: "nvme2",
            ana_group: 2,
            state: "inaccessible",
            nsid_count: 0,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_ctrl_id("nvme1").map(|e| e.state),
        Some("non-optimized")
    );
    assert_eq!(table.find_by_ctrl_id("nvme9"), None);

    assert_eq!(
        table.find_by_ana_group(2).map(|e| e.ctrl_id),
        Some("nvme2")
    );
    assert_eq!(table.find_by_ana_group(99), None);

    assert_eq!(
        table.find_by_state("optimized").map(|e| e.ctrl_id),
        Some("nvme0")
    );
    assert_eq!(table.find_by_state("persistent-loss"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nnvme0\t3\toptimized\t10\r\n\r\n   nvme1  4  persistent-loss  0  \r\n";
    let table = NvmeAnaTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_ana_group(3),
        Some(NvmeAnaEntry {
            ctrl_id: "nvme0",
            ana_group: 3,
            state: "optimized",
            nsid_count: 10,
        })
    );
    assert_eq!(
        table.find_by_state("persistent-loss"),
        Some(NvmeAnaEntry {
            ctrl_id: "nvme1",
            ana_group: 4,
            state: "persistent-loss",
            nsid_count: 0,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeAnaTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_ctrl_id("nvme0"), None);

    let blanks = NvmeAnaTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeAnaTable::parse("Ctrl  ANAGroup  State  NSIDs\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "nvme0 1 optimized 4";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.ctrl_id, "nvme0");
    assert_eq!(entry.state, "optimized");
    assert_eq!(entry.ctrl_id.as_ptr(), input.as_ptr());
    assert_eq!(entry.state.as_ptr(), input.get(8..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 optimized"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 1 optimized 4 extra"), Err(Errno::Einval));

    let bad_table = "\
Ctrl  ANAGroup  State  NSIDs
nvme0 1 optimized 4
badrow 1
";
    assert_eq!(NvmeAnaTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_invalid_integers_and_overflow() {
    assert_eq!(parse_line("nvme0 -1 optimized 4"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 +1 optimized 4"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0 abc optimized 4"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0 4294967296 optimized 4"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 1 optimized 4294967296"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0 4294967295 optimized 4294967295"),
        Ok(NvmeAnaEntry {
            ctrl_id: "nvme0",
            ana_group: u32::MAX,
            state: "optimized",
            nsid_count: u32::MAX,
        })
    );
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Ctrl  ANAGroup  State  NSIDs
Ctrl  ANAGroup  State  NSIDs
nvme0 1 optimized 4
";
    assert_eq!(NvmeAnaTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
nvme0 1 optimized 4
Ctrl  ANAGroup  State  NSIDs
";
    assert_eq!(NvmeAnaTable::parse(misplaced_header), Err(Errno::Einval));
}
