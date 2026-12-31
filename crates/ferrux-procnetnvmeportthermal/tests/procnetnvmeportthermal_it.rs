use ferrux_procnetnvmeportthermal::{MAX_ENTRIES, parse_port_thermal_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  Port  Ctrl  TempK  WarnK  CritK  State  \r\n\r\n\
1  10  310  353  363  ok\r\n\
2  10  355  353  363  warn\r\n\
\r\n\
3  20  368  353  363  critical\r\n";

    let table = parse_port_thermal_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let p2 = table.find_by_port_id(2).ok_or(Errno::Einval)?;
    assert_eq!(p2.ctrl_id, 10);
    assert_eq!(p2.temp_k, 355);
    assert_eq!(p2.state, "warn");

    let c20 = table.find_by_ctrl_id(20).ok_or(Errno::Einval)?;
    assert_eq!(c20.port_id, 3);
    assert_eq!(c20.temp_k, 368);
    assert_eq!(c20.state, "critical");

    let crit = table.find_by_state("critical").ok_or(Errno::Einval)?;
    assert_eq!(crit.port_id, 3);
    assert_eq!(crit.crit_k, 363);

    assert_eq!(table.count_by_port_id(1), 1);
    assert_eq!(table.count_by_port_id(99), 0);
    assert_eq!(table.count_by_ctrl_id(10), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("ok"), 1);
    assert_eq!(table.count_by_state("offline"), 0);
    assert!(table.find_by_port_id(99).is_none());
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_state("offline").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_port_thermal_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only = parse_port_thermal_table("Port  Ctrl  TempK  WarnK  CritK  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_port_thermal_table("4 30 305 350 360 ok\n4 31 352 350 360 warn\n")?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_port_id(4), 2);
    assert_eq!(headerless.count_by_ctrl_id(30), 1);
    assert_eq!(headerless.count_by_state("warn"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "1 10 310 350 360\n",
        "1 10 310 350 360 ok extra\n",
        "bad 10 310 350 360 ok\n",
        "1 -1 310 350 360 ok\n",
        "1 10 70000 350 360 ok\n",
        "1 10 310 +350 360 ok\n",
        "1 10 310 350 abc ok\n",
        "Port  Ctrl  TempK  WarnK  CritK  State\nPort  Ctrl  TempK  WarnK  CritK  State\n",
        "1 10 310 350 360 ok\nPort  Ctrl  TempK  WarnK  CritK  State\n",
    ];
    for case in cases {
        assert_eq!(parse_port_thermal_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("Port  Ctrl  TempK  WarnK  CritK  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "{i} 1 310 350 360 ok");
    }

    let table = parse_port_thermal_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_ctrl_id(1), MAX_ENTRIES);
    assert_eq!(table.count_by_state("ok"), MAX_ENTRIES);

    let last = table.find_by_port_id(63).ok_or(Errno::Einval)?;
    assert_eq!(last.temp_k, 310);

    input.push_str("64 1 310 350 360 ok\n");
    assert_eq!(parse_port_thermal_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
