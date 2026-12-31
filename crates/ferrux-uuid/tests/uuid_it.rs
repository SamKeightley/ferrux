use ferrux_types::Errno;
use ferrux_uuid::{Uuid, UuidVariant};

#[test]
fn nil_and_max_constants() {
    assert!(Uuid::NIL.is_nil());
    assert!(!Uuid::NIL.is_max());
    assert_eq!(Uuid::NIL.version(), 0);
    assert_eq!(Uuid::NIL.variant(), UuidVariant::Ncs);
    assert_eq!(
        &Uuid::NIL.format_hyphenated(),
        b"00000000-0000-0000-0000-000000000000"
    );

    assert!(Uuid::MAX.is_max());
    assert!(!Uuid::MAX.is_nil());
    assert_eq!(Uuid::MAX.version(), 15);
    assert_eq!(Uuid::MAX.variant(), UuidVariant::Future);
    assert_eq!(
        &Uuid::MAX.format_hyphenated(),
        b"ffffffff-ffff-ffff-ffff-ffffffffffff"
    );
}

#[test]
fn v7_construction_and_field_extraction() {
    let ts_ms: u64 = 0x017f_22e2_79b0;
    let rand_a: u16 = 0xfcc3; // upper 4 bits must be masked off
    let rand_b: u64 = 0xffff_b54f_0b7a_5c11; // upper 2 bits must be masked off

    let id = Uuid::new_v7(ts_ms, rand_a, rand_b);
    assert_eq!(id.version(), 7);
    assert_eq!(id.variant(), UuidVariant::Rfc4122);
    assert_eq!(id.timestamp_ms_v7(), Some(ts_ms));

    let bytes = id.as_bytes();
    assert_eq!(bytes[6] & 0x0f, 0x0c);
    assert_eq!(bytes[7], 0xc3);
    assert_eq!(bytes[8] & 0xc0, 0x80);
    assert_eq!(bytes[8] & 0x3f, 0x3f);
    assert_eq!(bytes[15], 0x11);
}

#[test]
fn hyphenated_and_simple_roundtrips() {
    let canonical = b"017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    let upper = b"017F22E2-79B0-7CC3-98C4-DC0C0C07398F";
    let simple = b"017f22e279b07cc398c4dc0c0c07398f";

    let u1 = Uuid::parse_hyphenated(canonical);
    let u2 = Uuid::parse_hyphenated(upper);
    let u3 = Uuid::parse_simple(simple);

    assert_eq!(u1, u2);
    assert_eq!(u1, u3);
    assert_eq!(
        u1.map(|u| u.format_hyphenated()),
        Ok(*canonical)
    );
    assert_eq!(u1.map(|u| u.version()), Ok(7));
    assert_eq!(u1.map(|u| u.variant()), Ok(UuidVariant::Rfc4122));
    assert_eq!(u1.and_then(|u| u.timestamp_ms_v7().ok_or(Errno::Einval)), Ok(0x017f_22e2_79b0));
}

#[test]
fn rejects_invalid_length_hyphens_and_hex() {
    assert_eq!(Uuid::parse_hyphenated(b"too-short"), Err(Errno::Einval));
    assert_eq!(
        Uuid::parse_hyphenated(b"017f22e2_79b0-7cc3-98c4-dc0c0c07398f"),
        Err(Errno::Einval)
    );
    assert_eq!(
        Uuid::parse_hyphenated(b"017f22e2-79b0_7cc3-98c4-dc0c0c07398f"),
        Err(Errno::Einval)
    );
    assert_eq!(
        Uuid::parse_hyphenated(b"017f22e2-79b0-7cc3_98c4-dc0c0c07398f"),
        Err(Errno::Einval)
    );
    assert_eq!(
        Uuid::parse_hyphenated(b"017f22e2-79b0-7cc3-98c4_dc0c0c07398f"),
        Err(Errno::Einval)
    );
    assert_eq!(
        Uuid::parse_hyphenated(b"zzzz22e2-79b0-7cc3-98c4-dc0c0c07398f"),
        Err(Errno::Einval)
    );
    assert_eq!(
        Uuid::parse_simple(b"017f22e279b07cc398c4dc0c0c07398"),
        Err(Errno::Einval)
    );
    assert_eq!(
        Uuid::parse_simple(b"017f22e279b07cc398c4dc0c0c07398g"),
        Err(Errno::Einval)
    );
}

#[test]
fn variant_version_inspection_and_hash_state() {
    let mut b = [0u8; 16];
    b[6] = 0x40;
    b[8] = 0x00;
    assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Ncs);
    assert_eq!(Uuid::from_bytes(b).version(), 4);
    assert_eq!(Uuid::from_bytes(b).timestamp_ms_v7(), None);

    b[8] = 0x80;
    assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Rfc4122);

    b[8] = 0xc0;
    assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Microsoft);

    b[8] = 0xe0;
    assert_eq!(Uuid::from_bytes(b).variant(), UuidVariant::Future);

    let u1 = Uuid::from_bytes(b);
    let u2 = Uuid::from_bytes(b);
    assert_eq!(u1.hash_state(), u2.hash_state());
    assert_ne!(u1.hash_state(), Uuid::NIL.hash_state());
}
