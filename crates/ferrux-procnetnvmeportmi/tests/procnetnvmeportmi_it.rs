use ferrux_procnetnvmeportmi::{MAX_ENTRIES, parse_port_mi_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  Port  Ctrl  MctpEid  MTU  MsgType  State  \r\n\r\n\
1  10  8   256  nvme-mi  ready\r\n\
2  10  12  64   pldm     busy\r\n\
\r\n\
3  20  16  512  nvme-mi  offline\r\n";

    let table = parse_port_mi_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let p2 = table.find_by_port_id(2).ok_or(Errno::Einval)?;
    assert_eq!(p2.ctrl_id, 10);
    assert_eq!(p2.mctp_eid, 12);
    assert_eq!(p2.msg_type, "pldm");
    assert_eq!(p2.state, "busy");

    let c20 = table.find_by_ctrl_id(20).ok_or(Errno::Einval)?;
    assert_eq!(c20.port_id, 3);
    assert_eq!(c20.mtu, 512);
    assert_eq!(c20.state, "offline");

    let off = table.find_by_state("offline").ok_or(Errno::Einval)?;
    assert_eq!(off.port_id, 3);
    assert_eq!(off.mctp_eid, 16);

    assert_eq!(table.count_by_port_id(1), 1);
    assert_eq!(table.count_by_port_id(99), 0);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("ready"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);
    assert!(table.find_by_port_id(99).is_none());
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_state("unknown").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_port_mi_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_port_mi_table("Port  Ctrl  MctpEid  MTU  MsgType  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_port_mi_table(
        "4 30 8 256 nvme-mi ready\n4 31 9 64 pldm busy\n",
    )?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_port_id(4), 2);
    assert_eq!(headerless.count_by_ctrl_id(30), 1);
    assert_eq!(headerless.count_by_state("busy"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "1 10 8 256 nvme-mi\n",
        "1 10 8 256 nvme-mi ready extra\n",
        "bad 10 8 256 nvme-mi ready\n",
        "1 -1 8 256 nvme-mi ready\n",
        "1 10 256 256 nvme-mi ready\n",
        "1 10 8 +256 nvme-mi ready\n",
        "1 10 8 abc nvme-mi ready\n",
        "Port  Ctrl  MctpEid  MTU  MsgType  State\nPort  Ctrl  MctpEid  MTU  MsgType  State\n",
        "1 10 8 256 nvme-mi ready\nPort  Ctrl  MctpEid  MTU  MsgType  State\n",
    ];
    for case in cases {
        assert_eq!(parse_port_mi_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("Port  Ctrl  MctpEid  MTU  MsgType  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "{i} 1 {i} 256 nvme-mi ready");
    }

    let table = parse_port_mi_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_ctrl_id(1), MAX_ENTRIES);
    assert_eq!(table.count_by_state("ready"), MAX_ENTRIES);

    let last = table.find_by_port_id(63).ok_or(Errno::Einval)?;
    assert_eq!(last.mctp_eid, 63);

    input.push_str("64 1 64 256 nvme-mi ready\n");
    assert_eq!(parse_port_mi_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
