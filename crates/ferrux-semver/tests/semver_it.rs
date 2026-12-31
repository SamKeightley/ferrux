use core::cmp::Ordering;
use ferrux_semver::{Version, matches_range, parse};
use ferrux_types::Errno;

#[test]
fn parse_valid_and_reject_malformed() -> Result<(), Errno> {
    let v = parse("1.2.3-alpha.1+build.0042")?;
    assert_eq!(
        v,
        Version {
            major: 1,
            minor: 2,
            patch: 3,
            pre: Some("alpha.1"),
            build: Some("build.0042"),
        }
    );

    let simple = parse("0.0.0")?;
    assert_eq!(simple.pre, None);
    assert_eq!(simple.build, None);

    // Leading zeros, missing components, empty identifiers, invalid chars, overflow.
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1.2.3-",
        "1.2.3+",
        "1.2.3-01",
        "1.2.3-alpha..1",
        "1.2.3+exp..1",
        "1.2.3-alpha_1",
        "1.2.3+build$1",
        "99999999999999999999999.0.0",
    ] {
        assert_eq!(parse(bad), Err(Errno::Einval), "expected error for {bad:?}");
    }
    Ok(())
}

#[test]
fn precedence_chain_and_build_metadata_ignored() -> Result<(), Errno> {
    let a = parse("1.0.0+20130313144700")?;
    let b = parse("1.0.0+exp.sha.5114f85")?;
    assert_eq!(a.cmp_precedence(&b), Ordering::Equal);

    let chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ];
    for pair in chain.windows(2) {
        if let [lo_s, hi_s] = pair {
            let lo = parse(lo_s)?;
            let hi = parse(hi_s)?;
            assert_eq!(lo.cmp_precedence(&hi), Ordering::Less, "{lo_s} < {hi_s}");
            assert_eq!(hi.cmp_precedence(&lo), Ordering::Greater, "{hi_s} > {lo_s}");
            assert_eq!(lo.cmp_precedence(&lo), Ordering::Equal);
        }
    }
    Ok(())
}

#[test]
fn caret_compatibility_and_matches_range() -> Result<(), Errno> {
    let req_major = parse("1.2.3")?;
    assert!(parse("1.2.3")?.is_compatible(&req_major));
    assert!(parse("1.9.9")?.is_compatible(&req_major));
    assert!(!parse("1.2.2")?.is_compatible(&req_major));
    assert!(!parse("2.0.0")?.is_compatible(&req_major));

    let req_minor = parse("0.2.3")?;
    assert!(parse("0.2.3")?.is_compatible(&req_minor));
    assert!(parse("0.2.9")?.is_compatible(&req_minor));
    assert!(!parse("0.2.2")?.is_compatible(&req_minor));
    assert!(!parse("0.3.0")?.is_compatible(&req_minor));

    let req_patch = parse("0.0.3")?;
    assert!(parse("0.0.3")?.is_compatible(&req_patch));
    assert!(parse("0.0.3+meta")?.is_compatible(&req_patch));
    assert!(!parse("0.0.4")?.is_compatible(&req_patch));
    assert!(!parse("0.0.2")?.is_compatible(&req_patch));

    let min = parse("1.2.0")?;
    let max = parse("2.0.0")?;
    assert!(!matches_range(&parse("1.1.9")?, Some(&min), Some(&max)));
    assert!(matches_range(&parse("1.2.0")?, Some(&min), Some(&max)));
    assert!(matches_range(&parse("1.9.9")?, Some(&min), Some(&max)));
    assert!(!matches_range(&parse("2.0.0")?, Some(&min), Some(&max)));
    assert!(matches_range(&parse("0.0.1")?, None, Some(&max)));
    assert!(matches_range(&parse("9.9.9")?, Some(&min), None));
    assert!(matches_range(&parse("0.0.0")?, None, None));
    Ok(())
}