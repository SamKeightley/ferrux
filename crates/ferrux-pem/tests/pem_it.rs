use ferrux_pem::{
    PEM_BEGIN_PREFIX, PEM_END_PREFIX, PEM_SUFFIX, PemBlock, encode_block, find_block,
};
use ferrux_types::Errno;

#[test]
fn certificate_and_key_round_trips_with_wrapping_and_crlf() {
    assert_eq!(PEM_BEGIN_PREFIX, b"-----BEGIN ");
    assert_eq!(PEM_END_PREFIX, b"-----END ");
    assert_eq!(PEM_SUFFIX, b"-----");

    // > 64 bytes body wraps onto two lines.
    let b64 = [b'A'; 70];
    let mut out = [0u8; 256];
    let n = encode_block(b"CERTIFICATE", &b64, &mut out).unwrap_or(0);
    let encoded = out.get(..n).unwrap_or(&[]);

    let (blk, rem) = match find_block(encoded) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(blk.label, b"CERTIFICATE");
    assert_eq!(blk.body.len(), 72); // 64 + '\n' + 6 + '\n'
    assert_eq!(blk.body.get(64), Some(&b'\n'));
    assert!(rem.is_empty());

    // CRLF input with preamble text.
    let crlf = b"preamble\r\n-----BEGIN PRIVATE KEY-----\r\nQUJDRA==\r\n-----END PRIVATE KEY-----\r\ntail";
    let (kblk, krem) = match find_block(crlf) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(
        kblk,
        PemBlock {
            label: b"PRIVATE KEY",
            body: b"QUJDRA==\r\n",
        }
    );
    assert_eq!(krem, b"tail");
}

#[test]
fn multi_block_stream_remainder() {
    let mut stream = [0u8; 256];
    let n1 = encode_block(b"CERTIFICATE", b"AAAA", &mut stream).unwrap_or(0);
    let n2 = encode_block(
        b"PRIVATE KEY",
        b"BBBB",
        stream.get_mut(n1..).unwrap_or(&mut []),
    )
    .unwrap_or(0);
    let total = n1.saturating_add(n2);

    let (b1, rem1) = match find_block(stream.get(..total).unwrap_or(&[])) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(b1.label, b"CERTIFICATE");
    assert_eq!(b1.body, b"AAAA\n");

    let (b2, rem2) = match find_block(rem1) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(b2.label, b"PRIVATE KEY");
    assert_eq!(b2.body, b"BBBB\n");
    assert!(rem2.is_empty());
}

#[test]
fn invalid_blocks_and_short_buffer() {
    // Mismatched labels.
    assert_eq!(
        find_block(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n"),
        Err(Errno::Einval)
    );
    // Missing footer.
    assert_eq!(
        find_block(b"-----BEGIN CERTIFICATE-----\nAAAA\n"),
        Err(Errno::Einval)
    );
    // Missing newline after BEGIN line.
    assert_eq!(
        find_block(b"-----BEGIN CERTIFICATE-----"),
        Err(Errno::Einval)
    );
    // Empty label.
    assert_eq!(
        find_block(b"-----BEGIN -----\nAAAA\n-----END -----\n"),
        Err(Errno::Einval)
    );

    // Invalid label on encode.
    let mut out = [0u8; 64];
    assert_eq!(encode_block(b"", b"AAAA", &mut out), Err(Errno::Einval));
    assert_eq!(encode_block(b"BAD-LABEL", b"AAAA", &mut out), Err(Errno::Einval));

    // Short output buffer on encode.
    let mut small = [0u8; 10];
    assert_eq!(
        encode_block(b"CERTIFICATE", b"AAAA", &mut small),
        Err(Errno::Enomem)
    );
}
