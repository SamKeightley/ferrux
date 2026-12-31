use ferrux_procnetnvmeportauth::{
    NvmePortAuthEntry, count_entries, find_by_port_id, find_by_subnqn, find_by_tls_mode,
    parse_into, parse_line,
};
use ferrux_types::Errno;

const SAMPLE: &str = "
Port  SubNQN  Auth  TLS  PSKId  State
1  nqn.2024-01.org.example:sub0  dhchap  tls13  psk-01  enforced
2  nqn.2024-01.org.example:sub1  none  required  psk-02  optional
3  nqn.2024-01.org.example:sub2  bi-dir  none  -  disabled
";

#[test]
fn nvmeportauth_parse_lookup_and_count() -> Result<(), Errno> {
    assert_eq!(count_entries(SAMPLE)?, 3);

    let mut buf = [NvmePortAuthEntry {
        port_id: 0,
        subnqn: "",
        auth_mode: "",
        tls_mode: "",
        psk_key_id: "",
        state: "",
    }; 4];
    let n = parse_into(SAMPLE, &mut buf)?;
    assert_eq!(n, 3);

    let by_port = find_by_port_id(SAMPLE, 2)?;
    assert_eq!(
        by_port,
        Some(NvmePortAuthEntry {
            port_id: 2,
            subnqn: "nqn.2024-01.org.example:sub1",
            auth_mode: "none",
            tls_mode: "required",
            psk_key_id: "psk-02",
            state: "optional",
        })
    );
    assert_eq!(find_by_port_id(SAMPLE, 99)?, None);

    let by_sub = find_by_subnqn(SAMPLE, "nqn.2024-01.org.example:sub2")?;
    assert_eq!(by_sub.map(|e| e.auth_mode), Some("bi-dir"));
    assert_eq!(find_by_subnqn(SAMPLE, "missing")?, None);

    let by_tls = find_by_tls_mode(SAMPLE, "tls13")?;
    assert_eq!(by_tls.map(|e| e.psk_key_id), Some("psk-01"));
    assert_eq!(find_by_tls_mode(SAMPLE, "tls12")?, None);

    let single = parse_line("65535 nqn.sub dhchap tls13 psk-99 enforced")?;
    assert_eq!(single.port_id, u16::MAX);

    // Empty input and header-only input succeed with 0 entries.
    assert_eq!(count_entries("")?, 0);
    assert_eq!(
        count_entries("Port  SubNQN  Auth  TLS  PSKId  State\n")?,
        0
    );

    Ok(())
}

#[test]
fn nvmeportauth_rejections() {
    // Missing field
    assert_eq!(parse_line("1 nqn.sub dhchap tls13 psk-01"), Err(Errno::Einval));
    // Extra field
    assert_eq!(
        parse_line("1 nqn.sub dhchap tls13 psk-01 enforced extra"),
        Err(Errno::Einval)
    );
    // Invalid port_id
    assert_eq!(
        parse_line("65536 nqn.sub dhchap tls13 psk-01 enforced"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_line("-1 nqn.sub dhchap tls13 psk-01 enforced"),
        Err(Errno::Einval)
    );
    // Header appearing after an entry is rejected as malformed data
    let dup_hdr =
        "1 nqn.sub dhchap tls13 psk-01 enforced\nPort SubNQN Auth TLS PSKId State\n";
    assert_eq!(count_entries(dup_hdr), Err(Errno::Einval));

    // Buffer too small
    let mut small = [NvmePortAuthEntry {
        port_id: 0,
        subnqn: "",
        auth_mode: "",
        tls_mode: "",
        psk_key_id: "",
        state: "",
    }; 1];
    assert_eq!(parse_into(SAMPLE, &mut small), Err(Errno::Enomem));
}
