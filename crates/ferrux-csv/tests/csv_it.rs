use ferrux_csv::{CsvField, CsvFieldIter, hash_state, validate_csv};
use ferrux_types::Errno;

#[test]
fn parses_unquoted_quoted_escaped_and_newlines() {
    let data = b"a,\"b,c\",\"d\"\"e\nf\"\r\n1,2,3\n";
    let mut r1 = CsvFieldIter::new(data);
    assert_eq!(r1.next(), Some(Ok(CsvField::Unquoted(b"a"))));
    assert_eq!(r1.next(), Some(Ok(CsvField::Quoted(b"b,c"))));
    assert_eq!(r1.next(), Some(Ok(CsvField::Quoted(b"d\"\"e\nf"))));
    assert_eq!(r1.next(), None);
    assert_eq!(r1.remaining(), b"1,2,3\n");

    let mut r2 = CsvFieldIter::new(r1.remaining());
    assert_eq!(r2.next(), Some(Ok(CsvField::Unquoted(b"1"))));
    assert_eq!(r2.next(), Some(Ok(CsvField::Unquoted(b"2"))));
    assert_eq!(r2.next(), Some(Ok(CsvField::Unquoted(b"3"))));
    assert_eq!(r2.next(), None);
    assert_eq!(r2.remaining(), b"");

    assert_eq!(validate_csv(data), Ok((2, 3)));
    assert_eq!(validate_csv(b""), Ok((0, 0)));
}

#[test]
fn rejects_ragged_rows_unclosed_quotes_and_stray_chars() {
    // Ragged row.
    assert_eq!(validate_csv(b"a,b,c\n1,2\n"), Err(Errno::Einval));
    // Unclosed quote.
    assert_eq!(validate_csv(b"\"abc"), Err(Errno::Einval));
    // Stray character after closing quote.
    assert_eq!(validate_csv(b"\"a\"x,b\n"), Err(Errno::Einval));
    // Bare quote in unquoted field.
    assert_eq!(validate_csv(b"a\"b,c\n"), Err(Errno::Einval));
    // Lone CR without LF.
    assert_eq!(validate_csv(b"a,b\rc,d"), Err(Errno::Einval));
}

#[test]
fn handles_trailing_empty_field() {
    let mut it = CsvFieldIter::new(b"a,b,");
    assert_eq!(it.next(), Some(Ok(CsvField::Unquoted(b"a"))));
    assert_eq!(it.next(), Some(Ok(CsvField::Unquoted(b"b"))));
    assert_eq!(it.next(), Some(Ok(CsvField::Unquoted(b""))));
    assert_eq!(it.next(), None);
    assert_eq!(validate_csv(b"a,b,\n1,2,3\n"), Ok((2, 3)));
}

#[test]
fn hash_state_is_deterministic_and_normalizes_eol() {
    let crlf = b"a,b\r\n1,\"2\"\r\n";
    let lf = b"a,b\n1,\"2\"\n";
    let diff = b"a,b\n1,\"3\"\n";

    assert_eq!(hash_state(crlf), hash_state(lf));
    assert_ne!(hash_state(lf), Ok(0));
    assert_ne!(hash_state(lf), hash_state(diff));
    assert_eq!(hash_state(b"a,b\n1\n"), Err(Errno::Einval));

    assert_ne!(
        CsvField::Unquoted(b"x").hash_state(),
        CsvField::Quoted(b"x").hash_state()
    );
}