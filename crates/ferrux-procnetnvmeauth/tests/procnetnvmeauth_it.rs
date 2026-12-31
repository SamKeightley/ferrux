use ferrux_procnetnvmeauth::{NvmeAuthEntry, NvmeAuthTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_entry_table_with_header_and_lookups() {
    let input = "\
Ctrl  HostNQN                                  Hash          DHGroup    Mode           Status
0     nqn.2014-08.org.nvmexpress:uuid:host0    hmac(sha256)  ffdhe2048  bidirectional  authenticated
1     nqn.2014-08.org.nvmexpress:uuid:host1    hmac(sha384)  ffdhe3072  unidirectional authenticated
2     nqn.2014-08.org.nvmexpress:uuid:host2    hmac(sha512)  null       bidirectional  failed
";
    let table = NvmeAuthTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(NvmeAuthEntry {
            ctrl_id: 0,
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host0",
            hash: "hmac(sha256)",
            dhgroup: "ffdhe2048",
            mode: "bidirectional",
            status: "authenticated",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeAuthEntry {
            ctrl_id: 1,
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host1",
            hash: "hmac(sha384)",
            dhgroup: "ffdhe3072",
            mode: "unidirectional",
            status: "authenticated",
        })
    );
    assert_eq!(
        iter.next(),
        Some(NvmeAuthEntry {
            ctrl_id: 2,
            hostnqn: "nqn.2014-08.org.nvmexpress:uuid:host2",
            hash: "hmac(sha512)",
            dhgroup: "null",
            mode: "bidirectional",
            status: "failed",
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_ctrl_id(1).map(|e| e.dhgroup),
        Some("ffdhe3072")
    );
    assert_eq!(table.find_by_ctrl_id(99), None);

    assert_eq!(
        table
            .find_by_hostnqn("nqn.2014-08.org.nvmexpress:uuid:host2")
            .map(|e| e.status),
        Some("failed")
    );
    assert_eq!(table.find_by_hostnqn("nqn.none"), None);

    assert_eq!(
        table.find_by_hash("hmac(sha256)").map(|e| e.ctrl_id),
        Some(0)
    );
    assert_eq!(table.find_by_hash("md5"), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n0\thost0\thmac(sha256)\tffdhe2048\tbidirectional\tauthenticated\r\n\r\n   3  host1  hmac(sha384)  null  unidirectional  pending  \r\n";
    let table = NvmeAuthTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_ctrl_id(0),
        Some(NvmeAuthEntry {
            ctrl_id: 0,
            hostnqn: "host0",
            hash: "hmac(sha256)",
            dhgroup: "ffdhe2048",
            mode: "bidirectional",
            status: "authenticated",
        })
    );
    assert_eq!(
        table.find_by_hash("hmac(sha384)"),
        Some(NvmeAuthEntry {
            ctrl_id: 3,
            hostnqn: "host1",
            hash: "hmac(sha384)",
            dhgroup: "null",
            mode: "unidirectional",
            status: "pending",
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = NvmeAuthTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_ctrl_id(0), None);

    let blanks = NvmeAuthTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        NvmeAuthTable::parse("Ctrl  HostNQN  Hash  DHGroup  Mode  Status\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "0 host0 hmac(sha256) ffdhe2048 bi ok";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.ctrl_id, 0);
    assert_eq!(entry.hostnqn, "host0");
    assert_eq!(entry.hash, "hmac(sha256)");
    assert_eq!(entry.dhgroup, "ffdhe2048");
    assert_eq!(entry.mode, "bi");
    assert_eq!(entry.status, "ok");
    assert_eq!(entry.hostnqn.as_ptr(), input.get(2..).unwrap().as_ptr());
    assert_eq!(entry.status.as_ptr(), input.get(34..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_invalid_ints_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 host0"), Err(Errno::Einval));
    assert_eq!(parse_line("0 host0 hmac(sha256)"), Err(Errno::Einval));
    assert_eq!(
        parse_line("0 host0 hmac(sha256) ffdhe2048"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 host0 hmac(sha256) ffdhe2048 bi"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("0 host0 hmac(sha256) ffdhe2048 bi ok extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("abc host0 hmac(sha256) ffdhe2048 bi ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("-1 host0 hmac(sha256) ffdhe2048 bi ok"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("4294967296 host0 hmac(sha256) ffdhe2048 bi ok"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Ctrl  HostNQN  Hash  DHGroup  Mode  Status
0 host0 hmac(sha256) ffdhe2048 bi ok
badrow host1
";
    assert_eq!(NvmeAuthTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Ctrl  HostNQN  Hash  DHGroup  Mode  Status
Ctrl  HostNQN  Hash  DHGroup  Mode  Status
0 host0 hmac(sha256) ffdhe2048 bi ok
";
    assert_eq!(NvmeAuthTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
0 host0 hmac(sha256) ffdhe2048 bi ok
Ctrl  HostNQN  Hash  DHGroup  Mode  Status
";
    assert_eq!(NvmeAuthTable::parse(misplaced_header), Err(Errno::Einval));
}
