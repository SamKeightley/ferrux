#![forbid(unsafe_code)]

use ferrux_cbor::{CborHead, MajorType};
use ferrux_types::Errno;

#[test]
fn roundtrip_all_major_types_and_arg_widths() -> Result<(), Errno> {
    let mut buf = [0u8; 16];
    let majors = [
        MajorType::Unsigned,
        MajorType::Negative,
        MajorType::Bytes,
        MajorType::Text,
        MajorType::Array,
        MajorType::Map,
        MajorType::Tag,
        MajorType::Simple,
    ];
    let args = [
        (0u64, 1usize),
        (23, 1),
        (24, 2),
        (u64::from(u8::MAX), 2),
        (u64::from(u8::MAX) + 1, 3),
        (u64::from(u16::MAX), 3),
        (u64::from(u16::MAX) + 1, 5),
        (u64::from(u32::MAX), 5),
        (u64::from(u32::MAX) + 1, 9),
        (u64::MAX, 9),
    ];

    for major in majors {
        for (arg, expected_len) in args {
            let head = CborHead {
                major,
                arg,
                indefinite: false,
            };
            let n = head.encode_head(&mut buf)?;
            assert_eq!(n, expected_len);
            let slice = buf.get(..n).ok_or(Errno::Einval)?;
            let (decoded, consumed) = CborHead::decode_head(slice)?;
            assert_eq!(consumed, n);
            assert_eq!(decoded, head);
        }
    }
    Ok(())
}

#[test]
fn indefinite_and_reserved_validation() -> Result<(), Errno> {
    let mut buf = [0u8; 4];

    for allowed in [
        MajorType::Bytes,
        MajorType::Text,
        MajorType::Array,
        MajorType::Map,
        MajorType::Simple,
    ] {
        let head = CborHead {
            major: allowed,
            arg: 0,
            indefinite: true,
        };
        assert_eq!(head.encode_head(&mut buf)?, 1);
        let (decoded, consumed) = CborHead::decode_head(&buf[..1])?;
        assert_eq!(consumed, 1);
        assert_eq!(decoded, head);
    }

    for disallowed in [MajorType::Unsigned, MajorType::Negative, MajorType::Tag] {
        let head = CborHead {
            major: disallowed,
            arg: 0,
            indefinite: true,
        };
        assert_eq!(head.encode_head(&mut buf), Err(Errno::Einval));
        let raw = [(disallowed.as_u8() << 5) | 31];
        assert_eq!(CborHead::decode_head(&raw), Err(Errno::Einval));
    }

    // Reserved additional info 28..=30
    for ai in 28u8..=30 {
        assert_eq!(CborHead::decode_head(&[ai]), Err(Errno::Einval));
    }

    // Truncated multi-byte argument
    assert_eq!(CborHead::decode_head(&[25, 0x01]), Err(Errno::Einval));
    assert_eq!(CborHead::decode_head(&[]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn deterministic_hash_state() {
    let h1 = CborHead {
        major: MajorType::Map,
        arg: 4,
        indefinite: false,
    };
    let h2 = h1;
    let h3 = CborHead {
        major: MajorType::Array,
        arg: 4,
        indefinite: false,
    };
    assert_eq!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
}