use ferrux_cobs::{
    decode, decode_with_sentinel, encode, encode_with_sentinel, max_encoded_len,
};
use ferrux_types::Errno;

#[test]
fn cheshire_baker_standard_vectors() {
    let cases: &[(&[u8], &[u8])] = &[
        (&[], &[0x01]),
        (&[0x00], &[0x01, 0x01]),
        (&[0x00, 0x00], &[0x01, 0x01, 0x01]),
        (&[0x11, 0x22, 0x00, 0x33], &[0x03, 0x11, 0x22, 0x02, 0x33]),
    ];

    let mut enc = [0u8; 32];
    let mut dec = [0u8; 32];

    for &(plain, expected) in cases {
        let n_enc = encode(plain, &mut enc);
        assert_eq!(n_enc, Ok(expected.len()));
        assert_eq!(enc.get(..expected.len()), Some(expected));

        let n_dec = decode(expected, &mut dec);
        assert_eq!(n_dec, Ok(plain.len()));
        assert_eq!(dec.get(..plain.len()), Some(plain));
    }
}

#[test]
fn max_run_254_and_255_nonzero_bytes() {
    let mut run254 = [0u8; 254];
    for (idx, slot) in run254.iter_mut().enumerate() {
        *slot = (idx as u8).saturating_add(1);
    }

    let mut enc = [0u8; 300];
    let mut dec = [0u8; 300];

    let n254 = encode(&run254, &mut enc);
    assert_eq!(n254, Ok(255));
    assert_eq!(enc.first().copied(), Some(0xff));
    assert_eq!(enc.get(1..255), Some(run254.as_slice()));
    assert_eq!(decode(&enc[..255], &mut dec), Ok(254));
    assert_eq!(dec.get(..254), Some(run254.as_slice()));

    let mut run255 = [0u8; 255];
    run255[..254].copy_from_slice(&run254);
    run255[254] = 0xff;

    let n255 = encode(&run255, &mut enc);
    assert_eq!(n255, Ok(257));
    assert_eq!(enc.first().copied(), Some(0xff));
    assert_eq!(enc.get(1..255), Some(run254.as_slice()));
    assert_eq!(enc.get(255..257), Some([0x02, 0xff].as_slice()));
    assert_eq!(decode(&enc[..257], &mut dec), Ok(255));
    assert_eq!(dec.get(..255), Some(run255.as_slice()));

    assert_eq!(max_encoded_len(0), 1);
    assert_eq!(max_encoded_len(254), 256);
    assert_eq!(max_encoded_len(usize::MAX), usize::MAX);
}

#[test]
fn rejects_malformed_frames_and_short_buffers() {
    let mut out = [0u8; 16];

    assert_eq!(decode(&[], &mut out), Err(Errno::Einval));
    assert_eq!(decode(&[0x00], &mut out), Err(Errno::Einval));
    assert_eq!(decode(&[0x03, 0x11, 0x00], &mut out), Err(Errno::Einval));
    assert_eq!(decode(&[0x04, 0x11, 0x22], &mut out), Err(Errno::Einval));

    let mut short = [0u8; 1];
    assert_eq!(encode(&[0x11, 0x22], &mut short), Err(Errno::Eoverflow));
    assert_eq!(decode(&[0x03, 0x11, 0x22], &mut short), Err(Errno::Eoverflow));
}

#[test]
fn sentinel_xor_roundtrip() {
    let payload = [0x00, 0x55, 0x11, 0x55, 0x22, 0x00, 0xff, 0x55];
    let sentinel: u8 = 0x55;
    let mut enc = [0u8; 32];
    let mut dec = [0u8; 32];

    let n_enc = encode_with_sentinel(&payload, sentinel, &mut enc).unwrap_or(0);
    assert!(n_enc > payload.len());
    let frame = enc.get(..n_enc).unwrap_or(&[]);
    assert!(!frame.contains(&sentinel));

    let n_dec = decode_with_sentinel(frame, sentinel, &mut dec);
    assert_eq!(n_dec, Ok(payload.len()));
    assert_eq!(dec.get(..payload.len()), Some(payload.as_slice()));
}
