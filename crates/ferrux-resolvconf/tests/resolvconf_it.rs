use ferrux_resolvconf::{
    ResolvDirective, ResolvOptions, next_directive, next_token, parse_options_summary,
};
use ferrux_types::Errno;

#[test]
fn parses_all_directives_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# hash comment\r\n\
; semicolon comment\n\
nameserver 1.1.1.1 # cloudflare\r\n\
domain local.lan\n\
search svc.cluster.local cluster.local ; inline semi\r\n\
sortlist 130.155.160.0/255.255.240.0 130.155.0.0\n\
options ndots:5 timeout:2 rotate\r\n";

    let expected = [
        ResolvDirective::Nameserver(b"1.1.1.1"),
        ResolvDirective::Domain(b"local.lan"),
        ResolvDirective::Search(b"svc.cluster.local cluster.local"),
        ResolvDirective::Sortlist(b"130.155.160.0/255.255.240.0 130.155.0.0"),
        ResolvDirective::Options(b"ndots:5 timeout:2 rotate"),
    ];

    let mut rest: &[u8] = doc;
    for want in expected {
        let (got, next) = next_directive(rest)?.ok_or(Errno::Einval)?;
        assert_eq!(got, want);
        rest = next;
    }

    assert_eq!(next_directive(rest)?, None);

    let (t1, trest) = next_token(b"svc.cluster.local cluster.local").ok_or(Errno::Einval)?;
    assert_eq!(t1, b"svc.cluster.local");
    let (t2, trest) = next_token(trest).ok_or(Errno::Einval)?;
    assert_eq!(t2, b"cluster.local");
    assert_eq!(next_token(trest), None);
    Ok(())
}

#[test]
fn parses_options_summary_defaults_and_overrides() -> Result<(), Errno> {
    assert_eq!(
        parse_options_summary(b"nameserver 8.8.8.8\n")?,
        ResolvOptions::default()
    );

    let doc = b"\
nameserver 9.9.9.9\n\
options ndots:3 timeout:10 edns0\n\
options attempts:4 rotate use-vc\n";
    assert_eq!(
        parse_options_summary(doc)?,
        ResolvOptions {
            ndots: 3,
            timeout_secs: 10,
            attempts: 4,
            rotate: true,
            use_vc: true,
        }
    );
    Ok(())
}

#[test]
fn rejects_invalid_directives_and_option_numbers() {
    assert_eq!(next_directive(b"nameserver\n"), Err(Errno::Einval));
    assert_eq!(next_directive(b"unknown foo\n"), Err(Errno::Einval));
    assert_eq!(
        parse_options_summary(b"options ndots:abc\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_options_summary(b"options timeout:999\n"),
        Err(Errno::Einval)
    );
    assert_eq!(
        parse_options_summary(b"options attempts:\n"),
        Err(Errno::Einval)
    );
}
