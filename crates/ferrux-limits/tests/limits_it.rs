use ferrux_limits::{LimitEntry, LimitType, LimitValue, lookup_limit, next_limit};
use ferrux_types::Errno;

#[test]
fn parses_limits_with_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# /etc/security/limits.conf\r\n\
\r\n\
*\tsoft\tnofile\t65536 # open files\r\n\
@staff hard core unlimited\n\
alice - memlock infinity\r\n\
bob hard priority -10\n";

    let (l1, rest) = next_limit(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        l1,
        LimitEntry {
            domain: b"*",
            limit_type: LimitType::Soft,
            item: b"nofile",
            value: LimitValue::Value(65536),
        }
    );

    let (l2, rest) = next_limit(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(l2.domain, b"@staff");
    assert_eq!(l2.limit_type, LimitType::Hard);
    assert_eq!(l2.value, LimitValue::Unlimited);

    let (l3, rest) = next_limit(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(l3.limit_type, LimitType::Both);
    assert_eq!(l3.value, LimitValue::Unlimited);

    let (l4, rest) = next_limit(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(l4.value, LimitValue::Value(-10));
    assert_eq!(next_limit(rest)?, None);

    let found = lookup_limit(doc, b"alice", LimitType::Soft, b"MEMLOCK")?.ok_or(Errno::Einval)?;
    assert_eq!(found.value, LimitValue::Unlimited);
    assert_eq!(
        lookup_limit(doc, b"*", LimitType::Hard, b"nofile")?,
        None
    );
    Ok(())
}

#[test]
fn rejects_malformed_limit_lines() {
    assert_eq!(next_limit(b"* soft nofile\n"), Err(Errno::Einval));
    assert_eq!(
        next_limit(b"* soft nofile 1024 extra\n"),
        Err(Errno::Einval)
    );
    assert_eq!(next_limit(b"* invalid nofile 1024\n"), Err(Errno::Einval));
    assert_eq!(next_limit(b"* soft nofile abc\n"), Err(Errno::Einval));
    assert_eq!(
        next_limit(b"* soft nofile 99999999999999999999999\n"),
        Err(Errno::Einval)
    );
}
