use ferrux_cachecontrol::{Directive, is_cacheable, next_directive};
use ferrux_types::Errno;

#[test]
fn cachecontrol_parse_standard_and_extensions() {
    let header = b" Public, max-age=300, S-MaxAge=600, max-stale, max-stale=60, min-fresh=10, stale-while-revalidate=30, no-cache, immutable, x-flag, x-tok=abc, x-quoted=\"hi, there\" ";
    let mut rest: &[u8] = header;
    let mut dirs = Vec::new();
    while let Some((d, next)) = next_directive(rest).expect("valid header") {
        dirs.push(d);
        rest = next;
    }

    assert_eq!(
        dirs,
        vec![
            Directive::Public,
            Directive::MaxAge(300),
            Directive::SMaxAge(600),
            Directive::MaxStale(None),
            Directive::MaxStale(Some(60)),
            Directive::MinFresh(10),
            Directive::StaleWhileRevalidate(30),
            Directive::NoCache,
            Directive::Immutable,
            Directive::Extension {
                name: b"x-flag",
                value: None,
            },
            Directive::Extension {
                name: b"x-tok",
                value: Some(b"abc"),
            },
            Directive::Extension {
                name: b"x-quoted",
                value: Some(b"hi, there"),
            },
        ]
    );

    assert_eq!(next_directive(b"  , , \t").expect("empty"), None);
    assert_eq!(is_cacheable(header), Ok(true));
    assert_eq!(is_cacheable(b"public, max-age=60"), Ok(true));
    assert_eq!(is_cacheable(b"no-store, max-age=0"), Ok(false));
    assert_eq!(is_cacheable(b"Private, max-age=10"), Ok(false));
}

#[test]
fn cachecontrol_rejections() {
    // Missing or invalid delta-seconds.
    assert_eq!(next_directive(b"max-age"), Err(Errno::Einval));
    assert_eq!(next_directive(b"max-age="), Err(Errno::Einval));
    assert_eq!(next_directive(b"max-age=abc"), Err(Errno::Einval));
    assert_eq!(next_directive(b"s-maxage=-5"), Err(Errno::Einval));
    assert_eq!(next_directive(b"max-stale=xyz"), Err(Errno::Einval));
    assert_eq!(
        next_directive(b"max-age=99999999999999999999999"),
        Err(Errno::Einval)
    );

    // Unclosed quote / dangling escape / trailing junk after quoted value.
    assert_eq!(next_directive(b"x=\"unclosed"), Err(Errno::Einval));
    assert_eq!(next_directive(b"x=\"bad\\"), Err(Errno::Einval));
    assert_eq!(next_directive(b"x=\"ok\"junk"), Err(Errno::Einval));

    // Unexpected value on bare flag directive.
    assert_eq!(next_directive(b"no-store=1"), Err(Errno::Einval));
    assert_eq!(next_directive(b"public=true"), Err(Errno::Einval));

    // Parse error propagates through is_cacheable even after no-store.
    assert_eq!(is_cacheable(b"no-store, max-age=bad"), Err(Errno::Einval));
}