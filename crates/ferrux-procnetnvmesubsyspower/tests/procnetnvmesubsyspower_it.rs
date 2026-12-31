use ferrux_procnetnvmesubsyspower::{MAX_ENTRIES, parse_subsys_power_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State  \r\n\r\n\
nqn.2014-08.org.nvmexpress:s1  10  0  9500  0     active\r\n\
nqn.2014-08.org.nvmexpress:s1  11  2  3500  250   idle\r\n\
\r\n\
nqn.2014-08.org.nvmexpress:s2  20  4  800   5000  suspended\r\n";

    let table = parse_subsys_power_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let s1 = table
        .find_by_subnqn("nqn.2014-08.org.nvmexpress:s1")
        .ok_or(Errno::Einval)?;
    assert_eq!(s1.ctrl_id, 10);
    assert_eq!(s1.max_power_mw, 9500);
    assert_eq!(s1.state, "active");

    let c11 = table.find_by_ctrl_id(11).ok_or(Errno::Einval)?;
    assert_eq!(c11.subnqn, "nqn.2014-08.org.nvmexpress:s1");
    assert_eq!(c11.power_state, 2);
    assert_eq!(c11.idle_ms, 250);
    assert_eq!(c11.state, "idle");

    let susp = table.find_by_state("suspended").ok_or(Errno::Einval)?;
    assert_eq!(susp.subnqn, "nqn.2014-08.org.nvmexpress:s2");
    assert_eq!(susp.max_power_mw, 800);
    assert_eq!(susp.idle_ms, 5000);

    assert_eq!(table.count_by_subnqn("nqn.2014-08.org.nvmexpress:s1"), 2);
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);
    assert_eq!(table.count_by_ctrl_id(20), 1);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("active"), 1);
    assert_eq!(table.count_by_state("offline"), 0);
    assert!(table.find_by_subnqn("nqn.missing").is_none());
    assert!(table.find_by_ctrl_id(99).is_none());
    assert!(table.find_by_state("offline").is_none());
    assert_eq!(table.iter().count(), 3);
    Ok(())
}

#[test]
fn parses_headerless_and_empty_inputs() -> Result<(), Errno> {
    let empty = parse_subsys_power_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_subsys_power_table("SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_subsys_power_table(
        "nqn.a 30 1 4200 100 active\nnqn.b 30 3 900 2000 idle\n",
    )?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_subnqn("nqn.a"), 1);
    assert_eq!(headerless.count_by_ctrl_id(30), 2);
    assert_eq!(headerless.count_by_state("idle"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "nqn.a 10 0 9000 0\n",
        "nqn.a 10 0 9000 0 active extra\n",
        "nqn.a bad 0 9000 0 active\n",
        "nqn.a 10 256 9000 0 active\n",
        "nqn.a 10 0 +9000 0 active\n",
        "nqn.a 10 0 9000 -1 active\n",
        "nqn.a 10 0 9000 abc active\n",
        "SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State\nSubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State\n",
        "nqn.a 10 0 9000 0 active\nSubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State\n",
    ];
    for case in cases {
        assert_eq!(parse_subsys_power_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("SubNQN  Ctrl  PowerState  MaxPowerMw  IdleMs  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "nqn.subsys.{i} 1 0 6000 {i} active");
    }

    let table = parse_subsys_power_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_ctrl_id(1), MAX_ENTRIES);
    assert_eq!(table.count_by_state("active"), MAX_ENTRIES);

    let last = table.find_by_subnqn("nqn.subsys.63").ok_or(Errno::Einval)?;
    assert_eq!(last.idle_ms, 63);

    input.push_str("nqn.subsys.64 1 0 6000 64 active\n");
    assert_eq!(parse_subsys_power_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
