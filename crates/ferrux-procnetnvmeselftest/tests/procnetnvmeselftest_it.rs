use ferrux_procnetnvmeselftest::{NvmeSelfTestEntry, NvmeSelfTestTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Ctrl  DSTCode  Status     Segment  POH   FailingLBA
0     1        completed  0        1200  0
1     0x02     failed     7        4820  0x1a2b3c
2     2        aborted    3        5100  0
";
    let table = NvmeSelfTestTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeSelfTestEntry {
            ctrl_id: 0,
            dst_code: 1,
            status: "completed",
            segment: 0,
            poh: 1200,
            failing_lba: 0,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSelfTestEntry {
            ctrl_id: 1,
            dst_code: 2,
            status: "failed",
            segment: 7,
            poh: 4820,
            failing_lba: 0x1a_2b3c,
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeSelfTestEntry {
            ctrl_id: 2,
            dst_code: 2,
            status: "aborted",
            segment: 3,
            poh: 5100,
            failing_lba: 0,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_ctrl_id(1).map(|e| e.failing_lba),
        Some(0x1a_2b3c)
    );
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(table.find_by_status("aborted").map(|e| e.poh), Some(5100));
    assert_eq!(table.find_by_status("unknown"), None);

    assert_eq!(table.find_by_segment(7).map(|e| e.ctrl_id), Some(1));
    assert_eq!(table.find_by_segment(9), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n0\t1\tcompleted\t0\t100\t0\r\n\r\n   3  2  failed  4  999  0xFF  \r\n";
    let table = NvmeSelfTestTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_ctrl_id(0),
        Some(NvmeSelfTestEntry {
            ctrl_id: 0,
            dst_code: 1,
            status: "completed",
            segment: 0,
            poh: 100,
            failing_lba: 0,
        })
    );
    assert_eq!(
        table.find_by_segment(4),
        Some(NvmeSelfTestEntry {
            ctrl_id: 3,
            dst_code: 2,
            status: "failed",
            segment: 4,
            poh: 999,
            failing_lba: 0xFF,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeSelfTestTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_ctrl_id(0), None);

    let blanks = NvmeSelfTestTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeSelfTestTable::parse("Ctrl  DSTCode  Status  Segment  POH  FailingLBA\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "0 1 completed 0 1200 0";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.status, "completed");
    assert_eq!(entry.status.as_ptr(), input.get(4..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 1"), Err(Errno::Einval));
    assert_eq!(parse_line("0 1 completed"), Err(Errno::Einval));
    assert_eq!(parse_line("0 1 completed 0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 1 completed 0 1200"), Err(Errno::Einval));
    assert_eq!(
        parse_line("0 1 completed 0 1200 0 extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("abc 1 completed 0 1200 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 0xZZ completed 0 1200 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 1 completed 256 1200 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 1 completed 0 -1 0"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 1 completed 0 1200 0xZZ"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Ctrl  DSTCode  Status  Segment  POH  FailingLBA
0 1 completed 0 1200 0
badrow 2
";
    assert_eq!(NvmeSelfTestTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Ctrl  DSTCode  Status  Segment  POH  FailingLBA
Ctrl  DSTCode  Status  Segment  POH  FailingLBA
0 1 completed 0 1200 0
";
    assert_eq!(NvmeSelfTestTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
0 1 completed 0 1200 0
Ctrl  DSTCode  Status  Segment  POH  FailingLBA
";
    assert_eq!(
        NvmeSelfTestTable::parse(misplaced_header),
        Err(Errno::Einval)
    );
}
