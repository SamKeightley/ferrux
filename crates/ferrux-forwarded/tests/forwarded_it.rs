use ferrux_forwarded::{ForwardedElement, next_element, parse_first_xff};
use ferrux_types::Errno;

#[test]
fn parses_multi_element_forwarded_header_with_ipv6_and_extension() -> Result<(), Errno> {
    let header = b"for=\"[2001:db8::1]:4711\";proto=https;host=example.com;ext=\"a,b;c\", For=192.0.2.60;By=203.0.113.43";

    let (e1, rest) = next_element(header)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e1,
        ForwardedElement {
            for_addr: Some(b"[2001:db8::1]:4711"),
            by: None,
            host: Some(b"example.com"),
            proto: Some(b"https"),
        }
    );

    let (e2, rest) = next_element(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        e2,
        ForwardedElement {
            for_addr: Some(b"192.0.2.60"),
            by: Some(b"203.0.113.43"),
            host: None,
            proto: None,
        }
    );

    assert_eq!(next_element(rest)?, None);
    assert_eq!(next_element(b"  \t ")?, None);
    Ok(())
}

#[test]
fn parses_first_xff_and_rejects_crlf() -> Result<(), Errno> {
    assert_eq!(
        parse_first_xff(b" 203.0.113.195, 70.41.3.18, 150.172.238.178")?,
        Some(b"203.0.113.195".as_slice())
    );
    assert_eq!(parse_first_xff(b" , 198.51.100.1 ")?, Some(b"198.51.100.1".as_slice()));
    assert_eq!(parse_first_xff(b"  ,  ")?, None);
    assert_eq!(parse_first_xff(b"1.2.3.4\r\nX-Evil: 1"), Err(Errno::Einval));
    assert_eq!(parse_first_xff(b"1.2.3.4\n"), Err(Errno::Einval));
    Ok(())
}

#[test]
fn rejects_malformed_elements_and_duplicate_keys() {
    let bad: [&[u8]; 6] = [
        b"noequals",
        b"=value",
        b"for=\"unclosed",
        b"for=1.2.3.4;FOR=5.6.7.8",
        b"for=\"a\" trailing",
        b", for=1.2.3.4",
    ];
    for case in bad {
        assert_eq!(next_element(case), Err(Errno::Einval));
    }
}
