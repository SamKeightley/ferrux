use ferrux_procnetnvmesubsysencrypt::{MAX_ENTRIES, parse_subsys_encrypt_table};
use ferrux_types::Errno;

#[test]
fn empty_and_blank_only_inputs_return_empty_table() {
    let empty = parse_subsys_encrypt_table("");
    assert!(matches!(empty, Ok(t) if t.is_empty()));

    let blanks = parse_subsys_encrypt_table("\r\n   \n\t\r\n");
    assert!(matches!(blanks, Ok(t) if t.is_empty()));
}

#[test]
fn headerless_table_and_lookups() -> Result<(), Errno> {
    let data = "\
nqn.2014-08.org.nvmexpress:subsys:a aes-256-xts 256 5001 active
nqn.2014-08.org.nvmexpress:subsys:a aes-256-gcm 256 5002 active
nqn.2014-08.org.nvmexpress:subsys:b none 0 0 disabled
";
    let table = parse_subsys_encrypt_table(data)?;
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
    assert_eq!(table.count_by_cipher("aes-256-xts"), 1);
    assert_eq!(table.count_by_cipher("aes-256-gcm"), 1);
    assert_eq!(table.count_by_cipher("chacha20"), 0);
    assert_eq!(table.count_by_state("active"), 2);
    assert_eq!(table.count_by_state("disabled"), 1);
    assert_eq!(table.count_by_state("rekeying"), 0);

    let first_gcm = table.find_by_cipher("aes-256-gcm");
    assert_eq!(first_gcm.map(|e| e.key_bits), Some(256));
    assert_eq!(first_gcm.map(|e| e.key_id), Some(5002));

    let first_disabled = table.find_by_state("disabled");
    assert_eq!(
        first_disabled.map(|e| e.subnqn),
        Some("nqn.2014-08.org.nvmexpress:subsys:b")
    );
    assert_eq!(table.find_by_cipher("none").map(|e| e.key_bits), Some(0));
    assert_eq!(table.get(3), None);
    Ok(())
}

#[test]
fn rejects_wrong_column_counts_and_numeric_overflow() {
    let too_few = "nqn.s1 aes-256-xts 256 1001\n";
    assert_eq!(parse_subsys_encrypt_table(too_few), Err(Errno::Einval));

    let too_many = "nqn.s1 aes-256-xts 256 1001 active extra\n";
    assert_eq!(parse_subsys_encrypt_table(too_many), Err(Errno::Einval));

    let u32_overflow = "nqn.s1 aes-256-xts 4294967296 1001 active\n";
    assert_eq!(parse_subsys_encrypt_table(u32_overflow), Err(Errno::Einval));

    let u64_overflow = "nqn.s1 aes-256-xts 256 18446744073709551616 active\n";
    assert_eq!(parse_subsys_encrypt_table(u64_overflow), Err(Errno::Einval));
}

#[test]
fn enforces_max_entries_capacity() {
    let mut buf = String::new();
    buf.push_str("SubNQN  Cipher  KeyBits  KeyID  State\n");
    for i in 0..MAX_ENTRIES {
        buf.push_str(&format!("nqn.s{i} aes-256-xts 256 {i} active\n"));
    }
    let exact = parse_subsys_encrypt_table(&buf);
    assert!(matches!(exact, Ok(t) if t.len() == MAX_ENTRIES));

    buf.push_str("nqn.overflow aes-256-xts 256 64 active\n");
    assert_eq!(parse_subsys_encrypt_table(&buf), Err(Errno::Eoverflow));
}
