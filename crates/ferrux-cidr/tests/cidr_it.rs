use ferrux_cidr::{Ipv4Cidr, Ipv6Cidr};
use ferrux_types::Errno;

#[test]
fn ipv4_parse_mask_containment_and_edges() -> Result<(), Errno> {
    let c = Ipv4Cidr::parse("192.168.1.42/24")?;
    assert_eq!(c.prefix_len(), 24);
    assert_eq!(c.network(), u32::from_be_bytes([192, 168, 1, 0]));
    assert_eq!(c.broadcast(), u32::from_be_bytes([192, 168, 1, 255]));
    assert!(c.contains(u32::from_be_bytes([192, 168, 1, 1])));
    assert!(c.contains(u32::from_be_bytes([192, 168, 1, 255])));
    assert!(!c.contains(u32::from_be_bytes([192, 168, 2, 0])));

    let sub = Ipv4Cidr::parse("192.168.1.128/25")?;
    let disjoint = Ipv4Cidr::parse("10.0.0.0/8")?;
    assert!(c.contains_cidr(&sub));
    assert!(!sub.contains_cidr(&c));
    assert!(c.overlaps(&sub));
    assert!(sub.overlaps(&c));
    assert!(!c.overlaps(&disjoint));

    let all = Ipv4Cidr::parse("0.0.0.0/0")?;
    assert_eq!(all.network(), 0);
    assert_eq!(all.broadcast(), u32::MAX);
    assert!(all.contains(u32::MAX));
    assert!(all.contains_cidr(&disjoint));

    let host = Ipv4Cidr::parse("10.1.2.3/32")?;
    assert_eq!(host.network(), host.broadcast());
    assert!(host.contains(u32::from_be_bytes([10, 1, 2, 3])));
    assert!(!host.contains(u32::from_be_bytes([10, 1, 2, 4])));
    Ok(())
}

#[test]
fn ipv6_parse_compression_containment_and_edges() -> Result<(), Errno> {
    let doc = Ipv6Cidr::parse("2001:db8::abcd/32")?;
    assert_eq!(doc.prefix_len(), 32);
    assert_eq!(doc.network(), 0x2001_0db8_0000_0000_0000_0000_0000_0000);
    assert!(doc.contains(0x2001_0db8_ffff_ffff_ffff_ffff_ffff_ffff));
    assert!(!doc.contains(0x2001_0db9_0000_0000_0000_0000_0000_0000));

    let sub = Ipv6Cidr::parse("2001:db8:1::/48")?;
    let other = Ipv6Cidr::parse("fe80::/10")?;
    assert!(doc.contains_cidr(&sub));
    assert!(!sub.contains_cidr(&doc));
    assert!(doc.overlaps(&sub));
    assert!(!doc.overlaps(&other));

    let all = Ipv6Cidr::parse("::/0")?;
    assert_eq!(all.network(), 0);
    assert!(all.contains(u128::MAX));
    assert!(all.contains_cidr(&other));

    let loopback = Ipv6Cidr::parse("::1/128")?;
    assert_eq!(loopback.network(), 1);
    assert!(loopback.contains(1));
    assert!(!loopback.contains(2));

    let full = Ipv6Cidr::parse("2001:0db8:0000:0000:0000:0000:0000:0001/128")?;
    assert_eq!(full.network(), 0x2001_0db8_0000_0000_0000_0000_0000_0001);
    Ok(())
}

#[test]
fn malformed_inputs_rejected() {
    assert_eq!(Ipv4Cidr::new(0, 33), Err(Errno::Einval));
    assert_eq!(Ipv6Cidr::new(0, 129), Err(Errno::Einval));

    for bad in [
        "",
        "192.168.1.1",
        "192.168.01.1/24",
        "192.168.1.256/24",
        "192.168.1/24",
        "192.168.1.1/33",
        "192.168.1.1/08",
        "192.168.1.1/",
    ] {
        assert_eq!(
            Ipv4Cidr::parse(bad),
            Err(Errno::Einval),
            "expected error for {bad:?}"
        );
    }

    for bad in [
        "",
        "2001:db8::1",
        "2001::db8::1/64",
        "2001:db8::1/129",
        "2001:db8::1/064",
        "2001:db8:1:2:3:4:5:6:7/64",
        "2001:db8:1:2:3:4:5::6:7/64",
        "2001:gggg::1/64",
        "2001:12345::1/64",
    ] {
        assert_eq!(
            Ipv6Cidr::parse(bad),
            Err(Errno::Einval),
            "expected error for {bad:?}"
        );
    }
}