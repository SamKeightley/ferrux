use ferrux_slip::{
    END, ESC, ESC_END, ESC_ESC, decode, encode, encode_with_leading_end, max_encoded_len,
};
use ferrux_types::Errno;

#[test]
fn empty_frame_and_max_len() {
    assert_eq!(max_encoded_len(0), 2);
    assert_eq!(max_encoded_len(10), 22);
    assert_eq!(max_encoded_len(usize::MAX), usize::MAX);

    let mut enc = [0u8; 8];
    let n = encode(b"", &mut enc);
    assert_eq!(n, Ok(1));
    assert_eq!(enc.get(..1), Some(&[END][..]));

    let mut dec = [0u8; 8];
    assert_eq!(decode(&[END], &mut dec), Ok((0, 1)));
}

#[test]
fn escaping_roundtrip_and_leading_end() {
    let payload = [0x01, END, 0x02, ESC, END, ESC, 0xFF];
    let mut enc = [0u8; 32];
    let n = encode(&payload, &mut enc);
    assert_eq!(n, Ok(12));
    if let Ok(len) = n
        && let Some(frame) = enc.get(..len)
    {
        assert_eq!(
            frame,
            &[
                0x01, ESC, ESC_END, 0x02, ESC, ESC_ESC, ESC, ESC_END, ESC, ESC_ESC, 0xFF, END
            ]
        );
        let mut dec = [0u8; 32];
        assert_eq!(decode(frame, &mut dec), Ok((payload.len(), len)));
        assert_eq!(dec.get(..payload.len()), Some(&payload[..]));
    }

    let n_lead = encode_with_leading_end(b"ok", &mut enc);
    assert_eq!(n_lead, Ok(4));
    assert_eq!(enc.get(..4), Some(&[END, b'o', b'k', END][..]));
}

#[test]
fn concatenated_multi_frame_streaming_decode() {
    let mut stream = [0u8; 32];
    let f1 = b"hi";
    let f2 = &[END, ESC];
    let mut pos: usize = 0;

    if let Some(dst) = stream.get_mut(pos..)
        && let Ok(w) = encode(f1, dst)
    {
        pos = pos.saturating_add(w);
    }
    if let Some(dst) = stream.get_mut(pos..)
        && let Ok(w) = encode(f2, dst)
    {
        pos = pos.saturating_add(w);
    }

    let mut dec = [0u8; 16];
    let s = stream.get(..pos).unwrap_or(&[]);
    let first = decode(s, &mut dec);
    assert_eq!(first, Ok((2, 3)));
    assert_eq!(dec.get(..2), Some(&f1[..]));

    let consumed1 = match first {
        Ok((_, c)) => c,
        Err(_) => 0,
    };
    let tail = s.get(consumed1..).unwrap_or(&[]);
    let second = decode(tail, &mut dec);
    assert_eq!(second, Ok((2, 5)));
    assert_eq!(dec.get(..2), Some(&f2[..]));
}

#[test]
fn rejects_malformed_escapes_and_short_buffers() {
    let mut dec = [0u8; 16];
    // Dangling ESC at EOF.
    assert_eq!(decode(&[0x01, ESC], &mut dec), Err(Errno::Einval));
    // Invalid escape sequence.
    assert_eq!(decode(&[ESC, 0x42, END], &mut dec), Err(Errno::Einval));
    // Missing END terminator.
    assert_eq!(decode(&[0x01, 0x02], &mut dec), Err(Errno::Einval));

    // Encode buffer too small.
    let mut tiny = [0u8; 1];
    assert_eq!(encode(&[END], &mut tiny), Err(Errno::Einval));
    // Decode buffer too small.
    assert_eq!(decode(&[0x01, 0x02, END], &mut tiny), Err(Errno::Einval));
}