use ferrux_rle::{NOOP_BYTE, max_encoded_len, packbits_decode, packbits_encode};
use ferrux_types::Errno;

#[test]
fn apple_tn1023_vector_and_roundtrip() {
    let unpacked: [u8; 24] = [
        0xAA, 0xAA, 0xAA, 0x80, 0x00, 0x2A, 0xAA, 0xAA, 0xAA, 0xAA, 0x80, 0x00, 0x2A, 0x22, 0xAA,
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    ];
    let tn1023_packed: [u8; 15] = [
        0xFE, 0xAA, 0x02, 0x80, 0x00, 0x2A, 0xFD, 0xAA, 0x03, 0x80, 0x00, 0x2A, 0x22, 0xF7, 0xAA,
    ];

    let mut enc = [0u8; 64];
    let elen = packbits_encode(&unpacked, &mut enc);
    assert_eq!(elen, Ok(tn1023_packed.len()));
    assert_eq!(enc.get(..tn1023_packed.len()), Some(&tn1023_packed[..]));

    let mut dec = [0u8; 64];
    let dlen = packbits_decode(&tn1023_packed, &mut dec);
    assert_eq!(dlen, Ok(unpacked.len()));
    assert_eq!(dec.get(..unpacked.len()), Some(&unpacked[..]));
}

#[test]
fn empty_noop_and_long_runs() {
    assert_eq!(max_encoded_len(0), 0);
    assert_eq!(max_encoded_len(128), 129);
    assert_eq!(max_encoded_len(129), 131);
    assert_eq!(max_encoded_len(usize::MAX), usize::MAX);

    let mut buf = [0u8; 512];
    assert_eq!(packbits_encode(&[], &mut buf), Ok(0));
    assert_eq!(packbits_decode(&[], &mut buf), Ok(0));

    // No-op byte 0x80 produces no output.
    assert_eq!(packbits_decode(&[NOOP_BYTE, NOOP_BYTE, 0x00, 0x42], &mut buf), Ok(1));
    assert_eq!(buf.first(), Some(&0x42));

    // >128-byte repeat run (200 x 0x77).
    let repeat_in = [0x77u8; 200];
    let mut enc = [0u8; 512];
    let elen = packbits_encode(&repeat_in, &mut enc);
    assert_eq!(elen, Ok(4)); // 2 runs: 128 + 72
    if let Ok(n) = elen
        && let Some(slice) = enc.get(..n)
    {
        assert_eq!(packbits_decode(slice, &mut buf), Ok(200));
        assert_eq!(buf.get(..200), Some(&repeat_in[..]));
    }

    // >128-byte literal run (200 distinct/non-repeating bytes).
    let mut lit_in = [0u8; 200];
    for (i, slot) in lit_in.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let elen2 = packbits_encode(&lit_in, &mut enc);
    assert!(elen2.is_ok());
    if let Ok(n) = elen2
        && let Some(slice) = enc.get(..n)
    {
        assert!(n <= max_encoded_len(lit_in.len()));
        assert_eq!(packbits_decode(slice, &mut buf), Ok(200));
        assert_eq!(buf.get(..200), Some(&lit_in[..]));
    }
}

#[test]
fn rejects_truncated_streams_and_undersized_buffers() {
    let mut out = [0u8; 16];
    // Literal header claims 3 bytes, only 1 follows.
    assert_eq!(packbits_decode(&[0x02, 0xAA], &mut out), Err(Errno::Einval));
    // Repeat header missing value byte.
    assert_eq!(packbits_decode(&[0xFE], &mut out), Err(Errno::Einval));

    // Decode buffer too small.
    let mut tiny = [0u8; 2];
    assert_eq!(packbits_decode(&[0xFE, 0xAA], &mut tiny), Err(Errno::Einval));
    // Encode buffer too small.
    assert_eq!(packbits_encode(&[1, 2, 3], &mut tiny), Err(Errno::Einval));
}
