use ferrux_procnetnvmectrlpower::{MAX_ENTRIES, parse_ctrl_power_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  Ctrl  PowerState  MaxPowerMw  IdleMs  WakeupMs  State  \r\n\r\n\
10  0  9500  0     2    active\r\n\
11  2  3500  250   15   idle\r\n\
\r\n\
20  2  800   5000  120  suspended\r\n";

    let table = parse_ctrl_power_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let c11 = table.find_by_ctrl_id(11).ok_or(Errno::Einval)?;
    assert_eq!(c11.power_state, 2);
    assert_eq!(c11.max_power_mw, 3500);
    assert_eq!(c11.idle_ms, 250);
    assert_eq!(c11.wakeup_ms, 15);
    assert_eq!(c11.state, "idle");

    let ps2 = table.find_by_power_state(2).ok_or(Errno::Einval)?;
    assert_eq!(ps2.ctrl_id, 11);

    let susp = table.find_by_state("suspended").ok_or(Errno::Einval)?;
    assert_eq!(susp.ctrl_id, 20);
    assert_eq!(susp.max_power_mw, 800);
    assert_eq!(susp.wakeup_ms, 120);

    assert_eq!(table.count_by_ctrl_id(10), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_power_state(2), 2);
    assert_eq!(table.count_by_power_state(9), 0);
    assert_eq!(table.count_by_state("active"), 1);
    assert_eq!(table.count_by_state("offline"), 0);
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_power_state(9).is_none());
    assert!(table.find_by_state("offline").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_ctrl_power_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_ctrl_power_table("Ctrl  PowerState  MaxPowerMw  IdleMs  WakeupMs  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_ctrl_power_table("30 1 4200 100 5 active\n30 3 900 2000 40 idle\n")?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_ctrl_id(30), 2);
    assert_eq!(headerless.count_by_power_state(3), 1);
    assert_eq!(headerless.count_by_state("idle"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "10 0 9000 0 1\n",
        "10 0 9000 0 1 active extra\n",
        "bad 0 9000 0 1 active\n",
        "10 256 9000 0 1 active\n",
        "10 0 +9000 0 1 active\n",
        "10 0 9000 -1 1 active\n",
        "10 0 9000 0 abc active\n",
        "Ctrl  PowerState  MaxPowerMw  IdleMs  WakeupMs  State\nCtrl  PowerState  MaxPowerMw  IdleMs  WakeupMs  State\n",
        "10 0 9000 0 1 active\nCtrl  PowerState  MaxPowerMw  IdleMs  WakeupMs  State\n",
    ];
    for case in cases {
        assert_eq!(parse_ctrl_power_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("Ctrl  PowerState  MaxPowerMw  IdleMs  WakeupMs  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "{i} 0 6000 {i} 3 active");
    }

    let table = parse_ctrl_power_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_power_state(0), MAX_ENTRIES);
    assert_eq!(table.count_by_state("active"), MAX_ENTRIES);

    let last = table.find_by_ctrl_id(63).ok_or(Errno::Einval)?;
    assert_eq!(last.idle_ms, 63);
    assert_eq!(last.wakeup_ms, 3);

    input.push_str("64 0 6000 64 3 active\n");
    assert_eq!(parse_ctrl_power_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
