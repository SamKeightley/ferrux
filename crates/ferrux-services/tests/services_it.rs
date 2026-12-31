use ferrux_services::{ServiceEntry, lookup_by_name, lookup_by_port, next_service};
use ferrux_types::Errno;

#[test]
fn parses_services_with_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# /etc/services\r\n\
\r\n\
http\t80/tcp\twww www-http # WorldWideWeb HTTP\r\n\
domain 53/udp\n";

    let (s1, rest) = next_service(doc)?.ok_or(Errno::Einval)?;
    assert_eq!(
        s1,
        ServiceEntry {
            name: b"http",
            port: 80,
            proto: b"tcp",
            aliases: b"www www-http",
        }
    );

    let (s2, rest) = next_service(rest)?.ok_or(Errno::Einval)?;
    assert_eq!(
        s2,
        ServiceEntry {
            name: b"domain",
            port: 53,
            proto: b"udp",
            aliases: b"",
        }
    );

    assert_eq!(next_service(rest)?, None);
    Ok(())
}

#[test]
fn lookups_by_name_alias_and_port() -> Result<(), Errno> {
    let doc = b"\
http 80/tcp www www-http\n\
https 443/tcp\n\
domain 53/udp\n\
domain 53/tcp\n";

    assert_eq!(lookup_by_name(doc, b"HTTP", b"TCP")?, Some(80));
    assert_eq!(lookup_by_name(doc, b"www-HTTP", b"tcp")?, Some(80));
    assert_eq!(lookup_by_name(doc, b"http", b"udp")?, None);
    assert_eq!(lookup_by_name(doc, b"domain", b"udp")?, Some(53));

    assert_eq!(lookup_by_port(doc, 443, b"TCP")?, Some(b"https".as_slice()));
    assert_eq!(lookup_by_port(doc, 53, b"udp")?, Some(b"domain".as_slice()));
    assert_eq!(lookup_by_port(doc, 443, b"udp")?, None);
    Ok(())
}

#[test]
fn rejects_malformed_service_entries() {
    assert_eq!(next_service(b"http\n"), Err(Errno::Einval));
    assert_eq!(next_service(b"http 80\n"), Err(Errno::Einval));
    assert_eq!(next_service(b"http 80/\n"), Err(Errno::Einval));
    assert_eq!(next_service(b"http /tcp\n"), Err(Errno::Einval));
    assert_eq!(next_service(b"http abc/tcp\n"), Err(Errno::Einval));
    assert_eq!(next_service(b"http 65536/tcp\n"), Err(Errno::Einval));
}
