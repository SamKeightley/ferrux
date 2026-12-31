use ferrux_procnetnvmehosttier::{MAX_ENTRIES, parse_host_tier_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_host_tier_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_host_tier_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2014-08.org.nvmexpress:uuid:host-a 0 hot 1024 4096 active
nqn.2014-08.org.nvmexpress:uuid:host-a 2 warm 4096 16384 active
nqn.2014-08.org.nvmexpress:uuid:host-b 2 cold 8192 8192 full
";
    let table = parse_host_tier_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(
        table.count_by_hostnqn("nqn.2014-08.org.nvmexpress:uuid:host-a"),
        2
    );
    assert_eq!(
        table.count_by_hostnqn("nqn.2014-08.org.nvmexpress:uuid:host-b"),
        1
    );
    assert_eq!(table.count_by_hostnqn("nqn.missing"), 0);
    assert_eq!(table.count_by_ctrl_id(2), 2);
    assert_eq!(table.count_by_ctrl_id(99), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("full"), 1);
    assert_eq!(table.count_by_state("migrating"), 0);

    let first_ctrl2 = table.find_by_ctrl_id(2);
    assert_eq!(first_ctrl2.map(|e| e.tier_name), Some("warm"));
    assert_eq!(first_ctrl2.map(|e| e.used_mb), Some(4096));
    assert_eq!(first_ctrl2.map(|e| e.capacity_mb), Some(16384));

    let first_full = table.find_by_state("full");
    assert_eq!(
        first_full.map(|e| e.hostnqn),
        Some("nqn.2014-08.org.nvmexpress:uuid:host-b")
    );
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.h1 0 hot 512 4096\n";
    assert_eq!(parse_host_tier_table(too_few), Err(Errno::Einval));

    let too_many = "nqn.h1 0 hot 512 4096 active extra\n";
    assert_eq!(parse_host_tier_table(too_many), Err(Errno::Einval));

    let u16_overflow = "nqn.h1 65536 hot 512 4096 active\n";
    assert_eq!(parse_host_tier_table(u16_overflow), Err(Errno::Einval));

    let used_overflow = "nqn.h1 0 hot 18446744073709551616 4096 active\n";
    assert_eq!(parse_host_tier_table(used_overflow), Err(Errno::Einval));

    let cap_overflow = "nqn.h1 0 hot 512 18446744073709551616 active\n";
    assert_eq!(parse_host_tier_table(cap_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("HostNQN  Ctrl  Tier  UsedMB  CapacityMB  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("nqn.h{i} {i} hot {i} 4096 active\n"));
    }
    let exact = parse_host_tier_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("nqn.overflow 64 hot 64 4096 active\n");
    assert_eq!(parse_host_tier_table(&buf), Err(Errno::Eoverflow));
}
