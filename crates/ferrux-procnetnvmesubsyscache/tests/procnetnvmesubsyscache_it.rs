use ferrux_procnetnvmesubsyscache::{MAX_ENTRIES, parse_subsys_cache_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_subsys_cache_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_subsys_cache_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2026-01.io.ferrux:subsys-a writeback 4096 95 active
nqn.2026-01.io.ferrux:subsys-b writethrough 8192 80 active
nqn.2026-01.io.ferrux:subsys-b none 0 0 disabled
";
    let table = parse_subsys_cache_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(table.count_by_subnqn("nqn.2026-01.io.ferrux:subsys-a"), 1);
    assert_eq!(table.count_by_subnqn("nqn.2026-01.io.ferrux:subsys-b"), 2);
    assert_eq!(table.count_by_subnqn("nqn.2026-01.io.ferrux:missing"), 0);
    assert_eq!(table.count_by_mode("writeback"), 1);
    assert_eq!(table.count_by_mode("writethrough"), 1);
    assert_eq!(table.count_by_mode("bypass"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("warming"), 0);

    let first_b = table.find_by_subnqn("nqn.2026-01.io.ferrux:subsys-b");
    assert_eq!(first_b.map(|e| e.mode), Some("writethrough"));
    assert_eq!(first_b.map(|e| e.size_mb), Some(8192));
    assert_eq!(first_b.map(|e| e.hit_pct), Some(80));

    let first_none = table.find_by_mode("none");
    assert_eq!(first_none.map(|e| e.state), Some("disabled"));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.2026-01.io.ferrux:subsys-a writeback 4096 90\n";
    assert_eq!(parse_subsys_cache_table(too_few), Err(Errno::Einval));

    let too_many = "nqn.2026-01.io.ferrux:subsys-a writeback 4096 90 active extra\n";
    assert_eq!(parse_subsys_cache_table(too_many), Err(Errno::Einval));

    let u8_overflow = "nqn.2026-01.io.ferrux:subsys-a writeback 4096 256 active\n";
    assert_eq!(parse_subsys_cache_table(u8_overflow), Err(Errno::Einval));

    let u64_overflow =
        "nqn.2026-01.io.ferrux:subsys-a writeback 18446744073709551616 90 active\n";
    assert_eq!(parse_subsys_cache_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("SubNQN  Mode  SizeMB  HitPct  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!(
            "nqn.2026-01.io.ferrux:subsys-{i} writeback {i} 90 active\n"
        ));
    }
    let exact = parse_subsys_cache_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("nqn.2026-01.io.ferrux:subsys-64 writeback 64 90 active\n");
    assert_eq!(parse_subsys_cache_table(&buf), Err(Errno::Eoverflow));
}
