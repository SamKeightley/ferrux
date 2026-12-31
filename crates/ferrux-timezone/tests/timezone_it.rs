use ferrux_timezone::{MAX_TIMEZONE_LEN, parse_timezone, validate_timezone};
use ferrux_types::Errno;

#[test]
fn parses_iana_and_utc_timezones_with_comments_and_crlf() -> Result<(), Errno> {
    let brisbane = parse_timezone(b"# /etc/timezone\r\n\r\n  Australia/Brisbane  \r\n")?;
    assert_eq!(brisbane.as_bytes(), b"Australia/Brisbane");
    assert_eq!(brisbane.area(), b"Australia");
    assert_eq!(brisbane.location(), Some(b"Brisbane".as_slice()));
    assert!(!brisbane.is_utc());

    let sub = parse_timezone(b"America/Argentina/Buenos_Aires\n")?;
    assert_eq!(sub.area(), b"America");
    assert_eq!(sub.location(), Some(b"Argentina/Buenos_Aires".as_slice()));
    assert!(!sub.is_utc());

    let utc = parse_timezone(b"UTC\n")?;
    assert_eq!(utc.area(), b"UTC");
    assert_eq!(utc.location(), None);
    assert!(utc.is_utc());

    assert!(validate_timezone(b"Etc/UTC")?.is_utc());
    assert!(validate_timezone(b"Etc/GMT+10")?.area() == b"Etc");
    assert!(validate_timezone(b"Etc/GMT-5")?.location() == Some(b"GMT-5".as_slice()));
    Ok(())
}

#[test]
fn rejects_malformed_timezone_identifiers() {
    assert_eq!(parse_timezone(b""), Err(Errno::Einval));
    assert_eq!(parse_timezone(b"# comment only\n"), Err(Errno::Einval));
    assert_eq!(parse_timezone(b"UTC\nEtc/UTC\n"), Err(Errno::Einval));
    assert_eq!(validate_timezone(b"/Australia/Brisbane"), Err(Errno::Einval));
    assert_eq!(validate_timezone(b"Australia/Brisbane/"), Err(Errno::Einval));
    assert_eq!(validate_timezone(b"Australia//Brisbane"), Err(Errno::Einval));
    assert_eq!(validate_timezone(b"../etc/passwd"), Err(Errno::Einval));
    assert_eq!(validate_timezone(b"America/New York"), Err(Errno::Einval));
    assert_eq!(validate_timezone(b"Foo.Bar"), Err(Errno::Einval));

    let too_long = [b'a'; MAX_TIMEZONE_LEN + 1];
    assert_eq!(validate_timezone(&too_long), Err(Errno::Einval));
}
