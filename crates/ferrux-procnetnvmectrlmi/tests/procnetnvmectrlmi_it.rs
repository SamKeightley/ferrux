use ferrux_procnetnvmectrlmi::{MAX_ENTRIES, parse_ctrl_mi_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  Ctrl  MctpEid  MTU  MsgType  RespUs  State  \r\n\r\n\
10  8   256  nvme-mi  420   ready\r\n\
10  12  64   pldm     1500  busy\r\n\
\r\n\
20  12  512  nvme-mi  9000  offline\r\n";

    let table = parse_ctrl_mi_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let c10 = table.find_by_ctrl_id(10).ok_or(Errno::Einval)?;
    assert_eq!(c10.mctp_eid, 8);
    assert_eq!(c10.mtu, 256);
    assert_eq!(c10.msg_type, "nvme-mi");
    assert_eq!(c10.resp_us, 420);
    assert_eq!(c10.state, "ready");

    let e12 = table.find_by_mctp_eid(12).ok_or(Errno::Einval)?;
    assert_eq!(e12.ctrl_id, 10);
    assert_eq!(e12.resp_us, 1500);
    assert_eq!(e12.state, "busy");

    let off = table.find_by_state("offline").ok_or(Errno::Einval)?;
    assert_eq!(off.ctrl_id, 20);
    assert_eq!(off.mtu, 512);
    assert_eq!(off.resp_us, 9000);

    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_mctp_eid(12), 2);
    assert_eq!(table.count_by_mctp_eid(99), 0);
    assert_eq!(table.count_by_state("ready"), 1);
    assert_eq!(table.count_by_state("unknown"), 0);
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_mctp_eid(99).is_none());
    assert!(table.find_by_state("unknown").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_ctrl_mi_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_ctrl_mi_table("Ctrl  MctpEid  MTU  MsgType  RespUs  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_ctrl_mi_table(
        "30 8 256 nvme-mi 120 ready\n30 9 64 pldm 340 busy\n",
    )?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_ctrl_id(30), 2);
    assert_eq!(headerless.count_by_mctp_eid(9), 1);
    assert_eq!(headerless.count_by_state("busy"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "10 8 256 nvme-mi 420\n",
        "10 8 256 nvme-mi 420 ready extra\n",
        "bad 8 256 nvme-mi 420 ready\n",
        "10 256 256 nvme-mi 420 ready\n",
        "10 8 -1 nvme-mi 420 ready\n",
        "10 8 256 nvme-mi +420 ready\n",
        "10 8 256 nvme-mi abc ready\n",
        "Ctrl  MctpEid  MTU  MsgType  RespUs  State\nCtrl  MctpEid  MTU  MsgType  RespUs  State\n",
        "10 8 256 nvme-mi 420 ready\nCtrl  MctpEid  MTU  MsgType  RespUs  State\n",
    ];
    for case in cases {
        assert_eq!(parse_ctrl_mi_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("Ctrl  MctpEid  MTU  MsgType  RespUs  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "{i} {i} 256 nvme-mi 500 ready");
    }

    let table = parse_ctrl_mi_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_state("ready"), MAX_ENTRIES);

    let last = table.find_by_ctrl_id(63).ok_or(Errno::Einval)?;
    assert_eq!(last.mctp_eid, 63);
    assert_eq!(last.resp_us, 500);

    input.push_str("64 64 256 nvme-mi 500 ready\n");
    assert_eq!(parse_ctrl_mi_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
