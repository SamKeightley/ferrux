use ferrux_procnetnvmezns::{NvmeZnsEntry, NvmeZnsTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Dev      Start     Cap       WP        State          Type
nvme0n1  0         262144    0         empty          seq_write_required
nvme0n1  0x40000   0x40000   0x41000   implicit_open  seq_write_required
nvme1n1  524288    262144    786432    full           seq_write_required
";
    let table = NvmeZnsTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeZnsEntry {
            dev: "nvme0n1",
            zone_start: 0,
            capacity: 262_144,
            write_ptr: 0,
            state: "empty",
            zone_type: "seq_write_required",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeZnsEntry {
            dev: "nvme0n1",
            zone_start: 0x40000,
            capacity: 0x40000,
            write_ptr: 0x41000,
            state: "implicit_open",
            zone_type: "seq_write_required",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeZnsEntry {
            dev: "nvme1n1",
            zone_start: 524_288,
            capacity: 262_144,
            write_ptr: 786_432,
            state: "full",
            zone_type: "seq_write_required",
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_dev("nvme1n1").map(|e| e.zone_start),
        Some(524_288)
    );
    assert_eq!(table.find_by_dev("nvme9n9"), None);

    assert_eq!(
        table.find_by_zone_start(0x40000).map(|e| e.write_ptr),
        Some(0x41000)
    );
    assert_eq!(table.find_by_zone_start(99), None);

    assert_eq!(table.find_by_state("full").map(|e| e.dev), Some("nvme1n1"));
    assert_eq!(table.find_by_state("offline"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nnvme0n1\t0\t1024\t0\tempty\tseq_write_required\r\n\r\n   nvme2n1  0x100  0x80  0x140  closed  conventional  \r\n";
    let table = NvmeZnsTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_dev("nvme0n1"),
        Some(NvmeZnsEntry {
            dev: "nvme0n1",
            zone_start: 0,
            capacity: 1024,
            write_ptr: 0,
            state: "empty",
            zone_type: "seq_write_required",
        })
    );
    assert_eq!(
        table.find_by_zone_start(0x100),
        Some(NvmeZnsEntry {
            dev: "nvme2n1",
            zone_start: 0x100,
            capacity: 0x80,
            write_ptr: 0x140,
            state: "closed",
            zone_type: "conventional",
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeZnsTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_dev("nvme0n1"), None);

    let blanks = NvmeZnsTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeZnsTable::parse("Dev  Start  Cap  WP  State  Type\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "nvme0n1 0 1024 512 closed swr";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.dev, "nvme0n1");
    assert_eq!(entry.state, "closed");
    assert_eq!(entry.zone_type, "swr");
    assert_eq!(entry.dev.as_ptr(), input.as_ptr());
    assert_eq!(entry.zone_type.as_ptr(), input.get(26..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0n1"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0n1 0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0n1 0 1024"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0n1 0 1024 0"), Err(Errno::Einval));
    assert_eq!(parse_line("nvme0n1 0 1024 0 empty"), Err(Errno::Einval));
    assert_eq!(
        parse_line("nvme0n1 0 1024 0 empty swr extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0n1 abc 1024 0 empty swr"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0n1 0 0xZZ 0 empty swr"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("nvme0n1 0 1024 -1 empty swr"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Dev  Start  Cap  WP  State  Type
nvme0n1 0 1024 0 empty swr
badrow 1
";
    assert_eq!(NvmeZnsTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Dev  Start  Cap  WP  State  Type
Dev  Start  Cap  WP  State  Type
nvme0n1 0 1024 0 empty swr
";
    assert_eq!(NvmeZnsTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
nvme0n1 0 1024 0 empty swr
Dev  Start  Cap  WP  State  Type
";
    assert_eq!(NvmeZnsTable::parse(misplaced_header), Err(Errno::Einval));
}
