use ferrux_procnettipclink::{LinkEntry, LinkTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_link_table_with_header_and_lookups() {
    let input = "\
Link  State  MTU  Priority  Tolerance  Window
1001001:eth0-1001002:eth0  up    1500  10  1500  50
1001001:udp0-1001003:udp0  down  1400  20  2000  100
1001001:eth1-1001004:eth1  up    9000  0   500   1
";
    let table = LinkTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(LinkEntry {
            link: "1001001:eth0-1001002:eth0",
            state: "up",
            mtu: 1500,
            priority: 10,
            tolerance: 1500,
            window: 50,
        })
    );
    assert_eq!(
        iter.next(),
        Some(LinkEntry {
            link: "1001001:udp0-1001003:udp0",
            state: "down",
            mtu: 1400,
            priority: 20,
            tolerance: 2000,
            window: 100,
        })
    );
    assert_eq!(
        iter.next(),
        Some(LinkEntry {
            link: "1001001:eth1-1001004:eth1",
            state: "up",
            mtu: 9000,
            priority: 0,
            tolerance: 500,
            window: 1,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(
        table.find_by_link("1001001:udp0-1001003:udp0"),
        Some(LinkEntry {
            link: "1001001:udp0-1001003:udp0",
            state: "down",
            mtu: 1400,
            priority: 20,
            tolerance: 2000,
            window: 100,
        })
    );
    assert_eq!(table.find_by_link("nonexistent"), None);

    assert_eq!(
        table.find_by_state("down").map(|e| e.link),
        Some("1001001:udp0-1001003:udp0")
    );
    assert_eq!(table.find_by_state("resetting"), None);

    let up_count = table.iter_by_state("up").count();
    assert_eq!(up_count, 2);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\n1001001:eth0-1001002:eth0\tup\t1500\t15\t1200\t75\r\n\r\n   1001001:eth1-1001003:eth1  resetting  1500  30  2500  120  \r\n";
    let table = LinkTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_link("1001001:eth0-1001002:eth0"),
        Some(LinkEntry {
            link: "1001001:eth0-1001002:eth0",
            state: "up",
            mtu: 1500,
            priority: 15,
            tolerance: 1200,
            window: 75,
        })
    );
    assert_eq!(
        table.find_by_state("resetting"),
        Some(LinkEntry {
            link: "1001001:eth1-1001003:eth1",
            state: "resetting",
            mtu: 1500,
            priority: 30,
            tolerance: 2500,
            window: 120,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = LinkTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_link("a"), None);
    assert_eq!(empty.find_by_state("up"), None);

    let blanks = LinkTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        LinkTable::parse("Link  State  MTU  Priority  Tolerance  Window\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_fields_borrow_from_input() {
    let input = "link0 up 1500 10 1500 50";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.link, "link0");
    assert_eq!(entry.state, "up");
    assert_eq!(entry.link.as_ptr(), input.as_ptr());
    assert_eq!(entry.state.as_ptr(), input.get(6..).unwrap().as_ptr());
}

#[test]
fn rejects_malformed_rows_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("link0"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up 1500"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up 1500 10"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up 1500 10 1500"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up 1500 10 1500 50 extra"), Err(Errno::Einval));

    let bad_table = "\
Link  State  MTU  Priority  Tolerance  Window
link0 up 1500 10 1500 50
badrow down 1500 10
";
    assert_eq!(LinkTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_invalid_integers_and_overflow() {
    assert_eq!(parse_line("link0 up -1 10 1500 50"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up +1 10 1500 50"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up abc 10 1500 50"), Err(Errno::Einval));
    assert_eq!(parse_line("link0 up 1500 10.5 1500 50"), Err(Errno::Einval));
    assert_eq!(
        parse_line("link0 up 1500 10 1500 4294967296"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("link0 up 4294967295 4294967295 4294967295 4294967295"),
        Ok(LinkEntry {
            link: "link0",
            state: "up",
            mtu: u32::MAX,
            priority: u32::MAX,
            tolerance: u32::MAX,
            window: u32::MAX,
        })
    );
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Link  State  MTU  Priority  Tolerance  Window
Link  State  MTU  Priority  Tolerance  Window
link0 up 1500 10 1500 50
";
    assert_eq!(LinkTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
link0 up 1500 10 1500 50
Link  State  MTU  Priority  Tolerance  Window
";
    assert_eq!(LinkTable::parse(misplaced_header), Err(Errno::Einval));
}
