use ferrux_robots::{Rule, is_allowed, next_rule};
use ferrux_types::Errno;

#[test]
fn parses_rules_with_comments_and_crlf() -> Result<(), Errno> {
    let doc = b"# top comment\r\n\
User-Agent: FerruxBot # inline\r\n\
Crawl-Delay: 10\n\
Unknown-Dir: ignored\n\
Disallow: /private/\n\
Allow: /private/public\r\n\
Sitemap: https://example.com/sitemap.xml\r\n";

    let expected = [
        Rule::UserAgent(b"FerruxBot"),
        Rule::CrawlDelay(10),
        Rule::Disallow(b"/private/"),
        Rule::Allow(b"/private/public"),
        Rule::Sitemap(b"https://example.com/sitemap.xml"),
    ];

    let mut rest: &[u8] = doc;
    for want in expected {
        let (got, next) = next_rule(rest)?.ok_or(Errno::Einval)?;
        assert_eq!(got, want);
        rest = next;
    }

    assert_eq!(next_rule(rest)?, None);
    Ok(())
}

#[test]
fn matches_agent_specificity_wildcards_anchors_and_ties() -> Result<(), Errno> {
    let robots = b"\
User-agent: *\n\
Disallow: /admin/\n\
Allow: /admin/status$\n\
Disallow: /*.pdf$\n\
Allow: /docs/\n\
\n\
User-agent: GoogleBot\n\
Disallow: /tmp\n\
Allow: /tmp\n\
\n\
User-agent: OpenBot\n\
Disallow:\n";

    // Fallback to *
    assert!(!is_allowed(robots, b"OtherBot", b"/admin/panel")?);
    assert!(is_allowed(robots, b"OtherBot", b"/admin/status")?);
    assert!(!is_allowed(robots, b"OtherBot", b"/admin/status/more")?);
    assert!(!is_allowed(robots, b"OtherBot", b"/files/report.pdf")?);
    assert!(is_allowed(robots, b"OtherBot", b"/files/report.pdf?download=1")?);
    assert!(is_allowed(robots, b"OtherBot", b"/index.html")?);

    // Exact agent group overrides * and Allow wins equal-length tie over Disallow
    assert!(is_allowed(robots, b"googlebot", b"/admin/panel")?);
    assert!(is_allowed(robots, b"googlebot", b"/tmp")?);

    // Empty Disallow allows all
    assert!(is_allowed(robots, b"OpenBot", b"/admin/panel")?);
    Ok(())
}

#[test]
fn rejects_invalid_crawl_delay() {
    assert_eq!(next_rule(b"Crawl-Delay: abc"), Err(Errno::Einval));
    assert_eq!(next_rule(b"Crawl-Delay: "), Err(Errno::Einval));
    assert_eq!(
        next_rule(b"Crawl-Delay: 18446744073709551616"),
        Err(Errno::Einval)
    );
    assert_eq!(
        is_allowed(b"User-agent: *\nCrawl-Delay: -1", b"bot", b"/"),
        Err(Errno::Einval)
    );
}
