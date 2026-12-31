use ferrux_procenviron::{ProcEnviron, ProcEnvironError};

#[test]
fn parses_utf8_binary_values_equals_and_trailing_nuls() -> Result<(), ProcEnvironError> {
    let input: &[u8] = b"PATH=/usr/bin:/bin\0OPT=a=b=c\0BIN=\xff\xfe\x80\0EMPTY=\0\0";
    let env = ProcEnviron::new(input);

    let entries: Vec<_> = env.iter().collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 4);

    assert_eq!(env.get_str("PATH")?, Some("/usr/bin:/bin"));
    assert_eq!(env.get_str("OPT")?, Some("a=b=c"));
    assert_eq!(env.get_str("EMPTY")?, Some(""));
    assert_eq!(env.get(b"BIN")?, Some(&b"\xff\xfe\x80"[..]));
    assert_eq!(env.get_str("BIN")?, None);
    assert_eq!(env.get_str("MISSING")?, None);

    // Duplicate key returns the first value.
    let dup = ProcEnviron::new(b"FOO=first\0FOO=second\0");
    assert_eq!(dup.get_str("FOO")?, Some("first"));
    Ok(())
}

#[test]
fn rejects_empty_keys_and_missing_equals() {
    assert_eq!(
        ProcEnviron::new(b"NOEQUALS\0")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcEnvironError::MissingEquals)
    );
    assert_eq!(
        ProcEnviron::new(b"=value\0")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Err(ProcEnvironError::EmptyKey)
    );
    assert_eq!(
        ProcEnviron::new(b"\0\0")
            .iter()
            .collect::<Result<Vec<_>, _>>(),
        Ok(Vec::new())
    );
}
