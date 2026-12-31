use ferrux_procnetnvmectrlcache::{MAX_ENTRIES, parse_ctrl_cache_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_ctrl_cache_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_ctrl_cache_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
0 writeback 4096 95 active
2 writethrough 8192 80 active
2 none 0 0 disabled
";
    let table = parse_ctrl_cache_table(data)?;
    assert_eq!(table.len(), 3);
    assert_eq!(table.count_by_ctrl_id(0), 1);
    assert_eq!(table.count_by_ctrl_id(2), 2);
    assert_eq!(table.count_by_ctrl_id(77), 0);
    assert_eq!(table.count_by_mode("writeback"), 1);
    assert_eq!(table.count_by_mode("writethrough"), 1);
    assert_eq!(table.count_by_mode("bypass"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("warming"), 0);

    let first_ctrl2 = table.find_by_ctrl_id(2);
    assert_eq!(first_ctrl2.map(|e| e.mode), Some("writethrough"));
    assert_eq!(first_ctrl2.map(|e| e.size_mb), Some(8192));
    assert_eq!(first_ctrl2.map(|e| e.hit_pct), Some(80));

    let first_none = table.find_by_mode("none");
    assert_eq!(first_none.map(|e| e.state), Some("disabled"));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "0 writeback 4096 90\n";
    assert_eq!(parse_ctrl_cache_table(too_few), Err(Errno::Einval));

    let too_many = "0 writeback 4096 90 active extra\n";
    assert_eq!(parse_ctrl_cache_table(too_many), Err(Errno::Einval));

    let u8_overflow = "0 writeback 4096 256 active\n";
    assert_eq!(parse_ctrl_cache_table(u8_overflow), Err(Errno::Einval));

    let ctrl_overflow = "65536 writeback 4096 90 active\n";
    assert_eq!(parse_ctrl_cache_table(ctrl_overflow), Err(Errno::Einval));

    let u64_overflow = "0 writeback 18446744073709551616 90 active\n";
    assert_eq!(parse_ctrl_cache_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("Ctrl  Mode  SizeMB  HitPct  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("{i} writeback {i} 90 active\n"));
    }
    let exact = parse_ctrl_cache_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("64 writeback 64 90 active\n");
    assert_eq!(parse_ctrl_cache_table(&buf), Err(Errno::Eoverflow));
}
