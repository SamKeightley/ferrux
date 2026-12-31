use ferrux_mpls::{
    LABEL_IMPLICIT_NULL, LABEL_IPV4_EXPLICIT_NULL, LABEL_IPV6_EXPLICIT_NULL, LABEL_ROUTER_ALERT,
    MAX_LABEL, MAX_STACK_DEPTH, MAX_TC, MPLS_ENTRY_LEN, MplsLabel, encode_stack, parse_stack,
};
use ferrux_types::Errno;

#[test]
fn single_and_multi_label_round_trip() {
    assert_eq!(LABEL_IPV4_EXPLICIT_NULL, 0);
    assert_eq!(LABEL_ROUTER_ALERT, 1);
    assert_eq!(LABEL_IPV6_EXPLICIT_NULL, 2);
    assert_eq!(LABEL_IMPLICIT_NULL, 3);

    // Single label entry with max label, TC, BOS, TTL.
    let single = [MplsLabel {
        label: MAX_LABEL,
        tc: MAX_TC,
        bottom_of_stack: true,
        ttl: 255,
    }];
    let payload = [0x45, 0x00, 0x00, 0x14];
    let mut buf = [0u8; 64];
    let written = encode_stack(&single, &payload, &mut buf);
    assert_eq!(written, Ok(MPLS_ENTRY_LEN + payload.len()));

    if let Ok(len) = written
        && let Some(pkt) = buf.get(..len)
    {
        assert_eq!(pkt.get(..4), Some(&[0xFF, 0xFF, 0xFF, 0xFF][..]));
        let mut parsed_labels = [MplsLabel {
            label: 0,
            tc: 0,
            bottom_of_stack: false,
            ttl: 0,
        }; 4];
        assert_eq!(
            parse_stack(pkt, &mut parsed_labels),
            Ok((1, &payload[..]))
        );
        assert_eq!(parsed_labels.first(), single.first());
    }

    // Multi-label stack: ensure only final emitted entry has BOS=true.
    let multi = [
        MplsLabel {
            label: 1000,
            tc: 5,
            bottom_of_stack: true, // should be cleared by encode_stack
            ttl: 64,
        },
        MplsLabel {
            label: 2048,
            tc: 2,
            bottom_of_stack: false,
            ttl: 63,
        },
        MplsLabel {
            label: LABEL_IPV4_EXPLICIT_NULL,
            tc: 0,
            bottom_of_stack: false, // should be set by encode_stack
            ttl: 1,
        },
    ];
    let written_multi = encode_stack(&multi, &payload, &mut buf);
    assert_eq!(written_multi, Ok(3 * MPLS_ENTRY_LEN + payload.len()));

    if let Ok(len) = written_multi
        && let Some(pkt) = buf.get(..len)
    {
        let mut parsed_labels = [MplsLabel {
            label: 0,
            tc: 0,
            bottom_of_stack: false,
            ttl: 0,
        }; 4];
        assert_eq!(
            parse_stack(pkt, &mut parsed_labels),
            Ok((3, &payload[..]))
        );
        assert_eq!(
            parsed_labels.first(),
            Some(&MplsLabel {
                label: 1000,
                tc: 5,
                bottom_of_stack: false,
                ttl: 64,
            })
        );
        assert_eq!(
            parsed_labels.get(1),
            Some(&MplsLabel {
                label: 2048,
                tc: 2,
                bottom_of_stack: false,
                ttl: 63,
            })
        );
        assert_eq!(
            parsed_labels.get(2),
            Some(&MplsLabel {
                label: LABEL_IPV4_EXPLICIT_NULL,
                tc: 0,
                bottom_of_stack: true,
                ttl: 1,
            })
        );
    }
}

#[test]
fn validation_and_error_cases() {
    // Invalid label / TC bounds.
    assert_eq!(
        MplsLabel {
            label: MAX_LABEL + 1,
            tc: 0,
            bottom_of_stack: true,
            ttl: 64,
        }
        .encode(),
        Err(Errno::Einval)
    );
    assert_eq!(
        MplsLabel {
            label: 16,
            tc: MAX_TC + 1,
            bottom_of_stack: true,
            ttl: 64,
        }
        .encode(),
        Err(Errno::Einval)
    );

    // Empty stack and stack exceeding MAX_STACK_DEPTH.
    let mut buf = [0u8; 128];
    assert_eq!(encode_stack(&[], &[], &mut buf), Err(Errno::Einval));
    let too_deep = [MplsLabel {
        label: 1,
        tc: 0,
        bottom_of_stack: false,
        ttl: 1,
    }; MAX_STACK_DEPTH + 1];
    assert_eq!(encode_stack(&too_deep, &[], &mut buf), Err(Errno::Einval));

    // Output buffer too small -> Enomem.
    let one = [MplsLabel {
        label: 42,
        tc: 1,
        bottom_of_stack: true,
        ttl: 32,
    }];
    let mut small = [0u8; MPLS_ENTRY_LEN - 1];
    assert_eq!(encode_stack(&one, &[], &mut small), Err(Errno::Enomem));

    // Truncated stack and missing BOS -> Einval.
    let mut out = [MplsLabel {
        label: 0,
        tc: 0,
        bottom_of_stack: false,
        ttl: 0,
    }; 4];
    assert_eq!(parse_stack(&[0u8; 3], &mut out), Err(Errno::Einval));
    let no_bos = [0x00, 0x01, 0x00, 0x40]; // BOS bit = 0
    assert_eq!(parse_stack(&no_bos, &mut out), Err(Errno::Einval));

    // out_labels too small -> Enomem.
    let mut empty_out: [MplsLabel; 0] = [];
    let with_bos = [0x00, 0x01, 0x01, 0x40]; // BOS bit = 1
    assert_eq!(parse_stack(&with_bos, &mut empty_out), Err(Errno::Enomem));
}
