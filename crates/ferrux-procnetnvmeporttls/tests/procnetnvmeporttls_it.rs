use ferrux_procnetnvmeporttls::{
    NvmePortTlsEntry, count_by_cipher_suite, count_by_port_id, count_by_tls_version,
    find_by_cipher_suite, find_by_port_id, find_by_tls_version, parse_line, parse_table,
};
use ferrux_types::Errno;

const EMPTY_ENTRY: NvmePortTlsEntry<'static> = NvmePortTlsEntry {
    port_id: 0,
    trtype: "",
    tls_version: "",
    cipher_suite: "",
    psk_key_ring: "",
    state: "",
};

#[test]
fn nvmeporttls_parse_lookup_and_count() -> Result<(), Errno> {
    let table = "\
Port  TrType  TLSVer  Cipher  KeyRing  State
1     tcp     tls1.3  TLS_AES_256_GCM_SHA384  .nvme  enabled
2     tcp     tls1.3  TLS_AES_128_GCM_SHA256  .nvme_alt  enabled

3     tcp     tls1.2  TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256  .nvme  pending
";

    let mut entries = [EMPTY_ENTRY; 4];
    let n = parse_table(table, &mut entries)?;
    assert_eq!(n, 3);

    let slice = entries.get(..n).ok_or(Errno::Einval)?;

    let p2 = find_by_port_id(slice, 2).ok_or(Errno::Einval)?;
    assert_eq!(p2.trtype, "tcp");
    assert_eq!(p2.tls_version, "tls1.3");
    assert_eq!(p2.cipher_suite, "TLS_AES_128_GCM_SHA256");
    assert_eq!(p2.psk_key_ring, ".nvme_alt");
    assert_eq!(p2.state, "enabled");

    let by_ver = find_by_tls_version(slice, "tls1.2").ok_or(Errno::Einval)?;
    assert_eq!(by_ver.port_id, 3);
    assert_eq!(by_ver.state, "pending");

    let by_cipher =
        find_by_cipher_suite(slice, "TLS_AES_256_GCM_SHA384").ok_or(Errno::Einval)?;
    assert_eq!(by_cipher.port_id, 1);

    assert!(find_by_port_id(slice, 99).is_none());
    assert!(find_by_tls_version(slice, "tls1.0").is_none());
    assert!(find_by_cipher_suite(slice, "UNKNOWN").is_none());

    assert_eq!(count_by_port_id(slice, 1), 1);
    assert_eq!(count_by_tls_version(slice, "tls1.3"), 2);
    assert_eq!(count_by_cipher_suite(slice, "TLS_AES_128_GCM_SHA256"), 1);

    Ok(())
}

#[test]
fn nvmeporttls_rejections() {
    assert_eq!(parse_line(""), Ok(None));
    assert_eq!(
        parse_line("  Port  TrType  TLSVer  Cipher  KeyRing  State  "),
        Ok(None)
    );
    assert_eq!(
        parse_line("1 tcp tls1.3 TLS_AES_256_GCM_SHA384 .nvme"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("1 tcp tls1.3 TLS_AES_256_GCM_SHA384 .nvme enabled extra"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("70000 tcp tls1.3 TLS_AES_256_GCM_SHA384 .nvme enabled"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("abc tcp tls1.3 TLS_AES_256_GCM_SHA384 .nvme enabled"),
        Err(Errno::Einval)
    );

    let table = "1 tcp tls1.3 TLS_AES_256_GCM_SHA384 .nvme enabled\n2 tcp tls1.3 TLS_AES_128_GCM_SHA256 .nvme enabled\n";
    let mut small = [EMPTY_ENTRY; 1];
    assert_eq!(parse_table(table, &mut small), Err(Errno::Enomem));
}
