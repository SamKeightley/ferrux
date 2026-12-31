use ferrux_osrelease::{
    OsReleaseEntry, QuoteKind, id, id_like, name, next_entry, pretty_name, unescape_double_quoted,
    version_id,
};
use ferrux_types::Errno;

#[test]
fn parses_osrelease_with_quotes_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# os-release\r\n\
\r\n\
ID=ferrux\r\n\
NAME='Ferrux OS'\n\
VERSION_ID=\"2026.12\"\r\n\
PRETTY_NAME=\"Ferrux \\\"Next\\\" \\$1 \\`v1\\` \\\\\"\n\
ID_LIKE=\"debian ubuntu\"\n";

    let (e1, rest) = next_entry(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e1,
        OsReleaseEntry {
            key: b"ID",
            value: b"ferrux",
            quote: QuoteKind::None,
        }
    );

    let (e2, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e2,
        OsReleaseEntry {
            key: b"NAME",
            value: b"Ferrux OS",
            quote: QuoteKind::Single,
        }
    );

    let (e3, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(e3.quote, QuoteKind::Double);
    assert_eq!(e3.value, b"2026.12");

    let (e4, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    let mut out = [0u8; 64];
    let n = unescape_double_quoted(e4.value, &mut out)?;
    assert_eq!(
        out.get(..n),
        Some(b"Ferrux \"Next\" $1 `v1` \\".as_slice())
    );

    let (e5, rest) = next_entry(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(e5.key, b"ID_LIKE");
    assert_eq!(next_entry(rest)?, None);

    assert_eq!(id(doc)?, Some(b"ferrux".as_slice()));
    assert_eq!(name(doc)?, Some(b"Ferrux OS".as_slice()));
    assert_eq!(version_id(doc)?, Some(b"2026.12".as_slice()));
    assert!(pretty_name(doc)?.is_some());
    assert_eq!(id_like(doc)?, Some(b"debian ubuntu".as_slice()));
    Ok(())
}

#[test]
fn rejects_malformed_osrelease_lines_and_escapes() {
    assert_eq!(next_entry(b"ID ferrux\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"1BAD=val\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"=val\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"NAME=\"unterminated\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"NAME='unterminated\n"), Err(Errno::Einval));
    assert_eq!(next_entry(b"NAME=\"ok\" trailing\n"), Err(Errno::Einval));

    let mut out = [0u8; 16];
    assert_eq!(unescape_double_quoted(b"abc\\", &mut out), Err(Errno::Einval));
    assert_eq!(unescape_double_quoted(b"\\n", &mut out), Err(Errno::Einval));
    let mut small = [0u8; 2];
    assert_eq!(unescape_double_quoted(b"abcd", &mut small), Err(Errno::Einval));
}
