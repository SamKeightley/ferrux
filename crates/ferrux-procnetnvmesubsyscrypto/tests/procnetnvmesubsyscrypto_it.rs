use ferrux_procnetnvmesubsyscrypto::{MAX_ENTRIES, parse_subsys_crypto_table};
use ferrux_types::Errno;

#[test]
fn parses_full_table_with_crlf_and_blank_lines() -> Result<(), Errno> {
    let input = "\r\n  SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State  \r\n\r\n\
nqn.2014-08.org.nvmexpress:s1  10  aes-256-xts        256  0  active\r\n\
nqn.2014-08.org.nvmexpress:s1  11  aes-128-gcm        128  1  rekeying\r\n\
\r\n\
nqn.2014-08.org.nvmexpress:s2  20  chacha20-poly1305  256  2  disabled\r\n";

    let table = parse_subsys_crypto_table(input)?;
    assert!(table.has_header());
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let s1 = table
        .find_by_subnqn("nqn.2014-08.org.nvmexpress:s1")
        .ok_or(Errno::Einval)?;
    assert_eq!(s1.ctrl_id, 10);
    assert_eq!(s1.cipher, "aes-256-xts");
    assert_eq!(s1.key_bits, 256);
    assert_eq!(s1.state, "active");

    let c11 = table.find_by_ctrl_id(11).ok_or(Errno::Einval)?;
    assert_eq!(c11.subnqn, "nqn.2014-08.org.nvmexpress:s1");
    assert_eq!(c11.cipher, "aes-128-gcm");
    assert_eq!(c11.key_slot, 1);
    assert_eq!(c11.state, "rekeying");

    let dis = table.find_by_state("disabled").ok_or(Errno::Einval)?;
    assert_eq!(dis.subnqn, "nqn.2014-08.org.nvmexpress:s2");
    assert_eq!(dis.cipher, "chacha20-poly1305");
    assert_eq!(dis.key_slot, 2);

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
    let empty = parse_subsys_crypto_table("   \r\n\n\t  ")?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.has_header());

    let header_only =
        parse_subsys_crypto_table("SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State\n")?;
    assert!(header_only.is_empty());
    assert!(header_only.has_header());

    let headerless = parse_subsys_crypto_table(
        "nqn.a 30 aes-256-xts 256 0 active\nnqn.b 30 aes-128-gcm 128 1 rekeying\n",
    )?;
    assert!(!headerless.has_header());
    assert_eq!(headerless.len(), 2);
    assert_eq!(headerless.count_by_subnqn("nqn.a"), 1);
    assert_eq!(headerless.count_by_ctrl_id(30), 2);
    assert_eq!(headerless.count_by_state("rekeying"), 1);
    Ok(())
}

#[test]
fn rejects_malformed_rows_and_header_errors() {
    let cases = [
        "nqn.a 10 aes-256-xts 256 0\n",
        "nqn.a 10 aes-256-xts 256 0 active extra\n",
        "nqn.a bad aes-256-xts 256 0 active\n",
        "nqn.a 10 aes-256-xts 70000 0 active\n",
        "nqn.a 10 aes-256-xts +256 0 active\n",
        "nqn.a 10 aes-256-xts 256 -1 active\n",
        "nqn.a 10 aes-256-xts 256 abc active\n",
        "SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State\nSubNQN  Ctrl  Cipher  KeyBits  KeySlot  State\n",
        "nqn.a 10 aes-256-xts 256 0 active\nSubNQN  Ctrl  Cipher  KeyBits  KeySlot  State\n",
    ];
    for case in cases {
        assert_eq!(parse_subsys_crypto_table(case), Err(Errno::Einval));
    }
}

#[test]
fn enforces_exact_capacity_and_overflow() -> Result<(), Errno> {
    let mut input = String::from("SubNQN  Ctrl  Cipher  KeyBits  KeySlot  State\n");
    for i in 0..MAX_ENTRIES {
        use core::fmt::Write;
        let _ = writeln!(input, "nqn.subsys.{i} 1 aes-256-xts 256 {i} active");
    }

    let table = parse_subsys_crypto_table(&input)?;
    assert_eq!(table.len(), MAX_ENTRIES);
    assert!(table.has_header());
    assert_eq!(table.count_by_ctrl_id(1), MAX_ENTRIES);
    assert_eq!(table.count_by_state("active"), MAX_ENTRIES);

    let last = table.find_by_subnqn("nqn.subsys.63").ok_or(Errno::Einval)?;
    assert_eq!(last.key_slot, 63);

    input.push_str("nqn.subsys.64 1 aes-256-xts 256 64 active\n");
    assert_eq!(parse_subsys_crypto_table(&input), Err(Errno::Eoverflow));
    Ok(())
}
