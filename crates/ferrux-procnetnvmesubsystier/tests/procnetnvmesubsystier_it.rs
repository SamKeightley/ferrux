use ferrux_procnetnvmesubsystier::{MAX_ENTRIES, parse_subsys_tier_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_subsys_tier_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_subsys_tier_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2014-08.org.nvmexpress:subsys:a hot 1024 4096 active
nqn.2014-08.org.nvmexpress:subsys:a warm 4096 16384 active
nqn.2014-08.org.nvmexpress:subsys:b cold 8192 8192 full
";
    let table = parse_subsys_tier_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(
        table.count_by_subnqn("nqn.2014-08.org.nvmexpress:subsys:a"),
        2
    );
    assert_eq!(
        table.count_by_subnqn("nqn.2014-08.org.nvmexpress:subsys:b"),
        1
    );
    assert_eq!(table.count_by_subnqn("nqn.missing"), 0);
    assert_eq!(table.count_by_tier_name("hot"), 1);
    assert_eq!(table.count_by_tier_name("warm"), 1);
    assert_eq!(table.count_by_tier_name("archive"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("full"), 1);
    assert_eq!(table.count_by_state("migrating"), 0);

    let first_warm = table.find_by_tier_name("warm");
    assert_eq!(first_warm.map(|e| e.used_mb), Some(4096));
    assert_eq!(first_warm.map(|e| e.capacity_mb), Some(16384));

    let first_full = table.find_by_state("full");
    assert_eq!(
        first_full.map(|e| e.subnqn),
        Some("nqn.2014-08.org.nvmexpress:subsys:b")
    );
    assert_eq!(table.find_by_tier_name("cold").map(|e| e.used_mb), Some(8192));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.s1 hot 512 4096\n";
    assert_eq!(parse_subsys_tier_table(too_few), Err(Errno::Einval));

    let too_many = "nqn.s1 hot 512 4096 active extra\n";
    assert_eq!(parse_subsys_tier_table(too_many), Err(Errno::Einval));

    let used_overflow = "nqn.s1 hot 18446744073709551616 4096 active\n";
    assert_eq!(parse_subsys_tier_table(used_overflow), Err(Errno::Einval));

    let cap_overflow = "nqn.s1 hot 512 18446744073709551616 active\n";
    assert_eq!(parse_subsys_tier_table(cap_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("SubNQN  Tier  UsedMB  CapacityMB  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("nqn.s{i} hot {i} 4096 active\n"));
    }
    let exact = parse_subsys_tier_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("nqn.overflow hot 64 4096 active\n");
    assert_eq!(parse_subsys_tier_table(&buf), Err(Errno::Eoverflow));
}
