use ferrux_systemdunit::{Entry, ParseError, SystemdUnit};

#[test]
fn parses_sections_entries_comments_crlf_and_resets() {
    let input = b"\
# Leading hash comment\r\n\
; Leading semicolon comment\r\n\
\r\n\
[Unit]\r\n\
Description = Example Service \r\n\
After=network.target\r\n\
\r\n\
[Service]\r\n\
ExecStart=/usr/bin/old\r\n\
ExecStart=\r\n\
ExecStart = /usr/bin/new --flag\r\n\
Environment=FOO=1\r\n\
Environment=\r\n\
Restart=on-failure\r\n\
";
    let unit = SystemdUnit::new(input);
    let mut it = unit.iter();

    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Unit",
            key: b"Description",
            value: b"Example Service",
        }))
    );
    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Unit",
            key: b"After",
            value: b"network.target",
        }))
    );
    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Service",
            key: b"ExecStart",
            value: b"/usr/bin/old",
        }))
    );
    let reset = it.next();
    assert_eq!(
        reset,
        Some(Ok(Entry {
            section: b"Service",
            key: b"ExecStart",
            value: b"",
        }))
    );
    if let Some(Ok(e)) = reset {
        assert!(e.is_reset());
    }
    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Service",
            key: b"ExecStart",
            value: b"/usr/bin/new --flag",
        }))
    );
    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Service",
            key: b"Environment",
            value: b"FOO=1",
        }))
    );
    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Service",
            key: b"Environment",
            value: b"",
        }))
    );
    assert_eq!(
        it.next(),
        Some(Ok(Entry {
            section: b"Service",
            key: b"Restart",
            value: b"on-failure",
        }))
    );
    assert_eq!(it.next(), None);

    assert!(unit.has_section(b"Unit"));
    assert!(unit.has_section(b"Service"));
    assert!(!unit.has_section(b"Install"));
    assert_eq!(
        unit.get(b"Unit", b"Description"),
        Some(b"Example Service".as_slice())
    );
    assert_eq!(
        unit.get(b"Service", b"ExecStart"),
        Some(b"/usr/bin/new --flag".as_slice())
    );
    assert_eq!(unit.get(b"Service", b"Environment"), None);
    assert_eq!(
        unit.get(b"Service", b"Restart"),
        Some(b"on-failure".as_slice())
    );
}

#[test]
fn rejects_malformed_lines() {
    let first_err = |input: &[u8]| SystemdUnit::new(input).iter().next().map(|r| r.map(|_| ()));

    assert_eq!(
        first_err(b"[Unit\n"),
        Some(Err(ParseError::UnclosedSection))
    );
    assert_eq!(first_err(b"[]\n"), Some(Err(ParseError::EmptySection)));
    assert_eq!(
        first_err(b"[Unit] extra\n"),
        Some(Err(ParseError::TrailingAfterSection))
    );
    assert_eq!(
        first_err(b"Key=Value\n"),
        Some(Err(ParseError::EntryOutsideSection))
    );
    assert_eq!(
        first_err(b"[Unit]\nNotAnEntry\n"),
        Some(Err(ParseError::MissingEquals))
    );
    assert_eq!(
        first_err(b"[Unit]\n=Value\n"),
        Some(Err(ParseError::EmptyKey))
    );
    assert_eq!(
        first_err(b"[Unit]\nBad Key=Value\n"),
        Some(Err(ParseError::InvalidKey))
    );
}
