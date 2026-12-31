use ferrux_proccrypto::{CryptoError, CryptoTable};

#[test]
fn parses_stanzas_fields_crlf_and_lookups() -> Result<(), CryptoError> {
    let input = concat!(
        "\r\n",
        "name         : sha256\r\n",
        "driver       : sha256-ni\r\n",
        "module       : sha256_ssse3\r\n",
        "priority     : 250\r\n",
        "refcnt       : 2\r\n",
        "selftest     : passed\r\n",
        "internal     : no\r\n",
        "type         : shash\r\n",
        "blocksize    : 64\r\n",
        "digestsize   : 32\r\n",
        "\r\n",
        "name         : aes\r\n",
        "driver       : aes-aesni\r\n",
        "type         : cipher\r\n",
        "blocksize    : 16\r\n",
        "min keysize  : 16\r\n",
        "max keysize  : 32",
    );

    let table = CryptoTable::new(input);
    let stanzas: Vec<_> = table.stanzas().collect::<Result<_, _>>()?;
    assert_eq!(stanzas.len(), 2);

    let sha = table.find_by_name("sha256")?.ok_or(CryptoError::InvalidLine)?;
    assert_eq!(sha.name()?, Some("sha256"));
    assert_eq!(sha.driver()?, Some("sha256-ni"));
    assert_eq!(sha.algo_type()?, Some("shash"));
    assert_eq!(sha.get("selftest")?, Some("passed"));
    assert_eq!(sha.get_u64("priority"), Some(250));
    assert_eq!(sha.get_u64("blocksize"), Some(64));
    assert_eq!(sha.get_u64("digestsize"), Some(32));
    assert_eq!(sha.get("missing")?, None);

    let aes = table
        .find_by_driver("aes-aesni")?
        .ok_or(CryptoError::InvalidLine)?;
    assert_eq!(aes.name()?, Some("aes"));
    assert_eq!(aes.get_u64("min keysize"), Some(16));
    assert_eq!(aes.get_u64("max keysize"), Some(32));

    assert_eq!(table.find_by_name("unknown")?, None);
    assert_eq!(table.find_by_driver("unknown")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_lines() {
    assert_eq!(
        CryptoTable::new("name sha256\n")
            .stanzas()
            .collect::<Result<Vec<_>, _>>(),
        Err(CryptoError::InvalidLine)
    );
    assert_eq!(
        CryptoTable::new(": sha256\n")
            .stanzas()
            .collect::<Result<Vec<_>, _>>(),
        Err(CryptoError::InvalidLine)
    );
}