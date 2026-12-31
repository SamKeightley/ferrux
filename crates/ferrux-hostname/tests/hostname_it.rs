use ferrux_hostname::{MAX_HOSTNAME_LEN, MAX_LABEL_LEN, parse_hostname, validate_hostname};
use ferrux_types::Errno;

#[test]
fn parses_single_label_and_fqdn_with_comments_and_crlf() -> Result<(), Errno> {
    let single = parse_hostname(b"# /etc/hostname\r\n\r\n  web-01  \r\n")?;
    assert_eq!(single.as_bytes(), b"web-01");
    assert!(!single.is_fqdn());
    assert_eq!(single.short_name(), b"web-01");
    assert_eq!(single.domain(), None);

    let fqdn = parse_hostname(b"node-1.prod.example.org\n")?;
    assert_eq!(fqdn.as_bytes(), b"node-1.prod.example.org");
    assert!(fqdn.is_fqdn());
    assert_eq!(fqdn.short_name(), b"node-1");
    assert_eq!(fqdn.domain(), Some(b"prod.example.org".as_slice()));

    let max_label = [b'a'; MAX_LABEL_LEN];
    assert!(validate_hostname(&max_label).is_ok());
    Ok(())
}

#[test]
fn rejects_invalid_hostnames() {
    assert_eq!(parse_hostname(b""), Err(Errno::Einval));
    assert_eq!(parse_hostname(b"# only comment\n"), Err(Errno::Einval));
    assert_eq!(parse_hostname(b"host1\nhost2\n"), Err(Errno::Einval));
    assert_eq!(validate_hostname(b"-bad"), Err(Errno::Einval));
    assert_eq!(validate_hostname(b"bad-"), Err(Errno::Einval));
    assert_eq!(validate_hostname(b"bad_char"), Err(Errno::Einval));
    assert_eq!(validate_hostname(b".leading"), Err(Errno::Einval));
    assert_eq!(validate_hostname(b"trailing."), Err(Errno::Einval));
    assert_eq!(validate_hostname(b"a..b"), Err(Errno::Einval));

    let too_long_label = [b'a'; MAX_LABEL_LEN + 1];
    assert_eq!(validate_hostname(&too_long_label), Err(Errno::Einval));

    let mut too_long = [b'a'; MAX_HOSTNAME_LEN + 1];
    for i in (60..too_long.len()).step_by(60) {
        if let Some(slot) = too_long.get_mut(i) {
            *slot = b'.';
        }
    }
    assert_eq!(validate_hostname(&too_long), Err(Errno::Einval));
}
