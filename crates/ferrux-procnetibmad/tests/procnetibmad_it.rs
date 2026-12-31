use ferrux_procnetibmad::{MadAgentEntry, MadAgentTable, parse_line};
use ferrux_types::Errno;

#[test]
fn parses_multi_agent_table_with_header_and_lookups() {
    let input = "\
Device  Port  Agent  Class  Version  QPN
mlx5_0  1     1      0x01   1        0
mlx5_0  2     2      81     1        0
hfi1_0  1     7      0X03   2        1
";
    let table = MadAgentTable::parse(input).unwrap();
    assert_eq!(table.count(), 3);
    assert!(!table.is_empty());

    let mut iter = table.iter();
    assert_eq!(
        iter.next(),
        Some(MadAgentEntry {
            device: "mlx5_0",
            port: 1,
            agent_id: 1,
            mgmt_class: 0x01,
            version: 1,
            qpn: 0,
        })
    );
    assert_eq!(
        iter.next(),
        Some(MadAgentEntry {
            device: "mlx5_0",
            port: 2,
            agent_id: 2,
            mgmt_class: 0x81,
            version: 1,
            qpn: 0,
        })
    );
    assert_eq!(
        iter.next(),
        Some(MadAgentEntry {
            device: "hfi1_0",
            port: 1,
            agent_id: 7,
            mgmt_class: 0x03,
            version: 2,
            qpn: 1,
        })
    );
    assert_eq!(iter.next(), None);

    assert_eq!(table.find_by_device("mlx5_0").map(|e| e.agent_id), Some(1));
    assert_eq!(table.find_by_device("mlx5_1"), None);

    assert_eq!(
        table.find_by_device_port("mlx5_0", 2).map(|e| e.mgmt_class),
        Some(0x81)
    );
    assert_eq!(table.find_by_device_port("mlx5_0", 3), None);

    assert_eq!(table.find_by_agent_id(7).map(|e| e.device), Some("hfi1_0"));
    assert_eq!(table.find_by_agent_id(99), None);
}

#[test]
fn parses_without_header_and_handles_crlf_and_blank_lines() {
    let input = "\r\n  \r\nmlx5_0\t1\t10\t0x04\t2\t1\r\n\r\n   mlx5_1  2  11  ff  1  0  \r\n";
    let table = MadAgentTable::parse(input).unwrap();
    assert_eq!(table.count(), 2);
    assert_eq!(
        table.find_by_agent_id(10),
        Some(MadAgentEntry {
            device: "mlx5_0",
            port: 1,
            agent_id: 10,
            mgmt_class: 0x04,
            version: 2,
            qpn: 1,
        })
    );
    assert_eq!(
        table.find_by_agent_id(11),
        Some(MadAgentEntry {
            device: "mlx5_1",
            port: 2,
            agent_id: 11,
            mgmt_class: 0xFF,
            version: 1,
            qpn: 0,
        })
    );
}

#[test]
fn header_only_and_empty_tables_are_empty() {
    let empty = MadAgentTable::parse("").unwrap();
    assert_eq!(empty.count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.find_by_device("mlx5_0"), None);

    let blanks = MadAgentTable::parse("\r\n   \n\t\r\n").unwrap();
    assert_eq!(blanks.count(), 0);
    assert!(blanks.is_empty());

    let header_only =
        MadAgentTable::parse("Device  Port  Agent  Class  Version  QPN\r\n\n").unwrap();
    assert_eq!(header_only.count(), 0);
    assert!(header_only.is_empty());
    assert_eq!(header_only.iter().next(), None);
}

#[test]
fn zero_copy_device_borrows_from_input() {
    let input = "mlx5_0 1 3 0x01 1 0";
    let entry = parse_line(input).unwrap();
    assert_eq!(entry.device, "mlx5_0");
    assert_eq!(entry.device.as_ptr(), input.as_ptr());
}

#[test]
fn rejects_malformed_rows_and_column_mismatches() {
    assert_eq!(parse_line(""), Err(Errno::Einval));
    assert_eq!(parse_line("   \r\n"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1 1"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1 1 0x01"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1 1 0x01 1"), Err(Errno::Einval));
    assert_eq!(
        parse_line("mlx5_0 1 1 0x01 1 0 extra"),
        Err(Errno::Einval)
    );

    let bad_table = "\
Device  Port  Agent  Class  Version  QPN
mlx5_0 1 1 0x01 1 0
badrow 1 2
";
    assert_eq!(MadAgentTable::parse(bad_table), Err(Errno::Einval));
}

#[test]
fn rejects_invalid_hex_and_integers_and_overflow() {
    assert_eq!(parse_line("mlx5_0 1 1 0x 1 0"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1 1 0xGG 1 0"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1 1 0x100 1 0"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 1 1 -1 1 0"), Err(Errno::Einval));
    assert_eq!(parse_line("mlx5_0 256 1 0x01 1 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("mlx5_0 1 4294967296 0x01 1 0"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("mlx5_0 1 1 0x01 256 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("mlx5_0 1 1 0x01 1 4294967296"),
        Err(Errno::Einval)
    );
    assert_eq!(parse_line("mlx5_0 +1 1 0x01 1 0"), Err(Errno::Einval));
    assert_eq!(
        parse_line("mlx5_0 255 4294967295 0xff 255 4294967295"),
        Ok(MadAgentEntry {
            device: "mlx5_0",
            port: u8::MAX,
            agent_id: u32::MAX,
            mgmt_class: u8::MAX,
            version: u8::MAX,
            qpn: u32::MAX,
        })
    );
}

#[test]
fn rejects_duplicate_or_misplaced_header() {
    let dup_header = "\
Device  Port  Agent  Class  Version  QPN
Device  Port  Agent  Class  Version  QPN
mlx5_0 1 1 0x01 1 0
";
    assert_eq!(MadAgentTable::parse(dup_header), Err(Errno::Einval));

    let misplaced_header = "\
mlx5_0 1 1 0x01 1 0
Device  Port  Agent  Class  Version  QPN
";
    assert_eq!(MadAgentTable::parse(misplaced_header), Err(Errno::Einval));
}
