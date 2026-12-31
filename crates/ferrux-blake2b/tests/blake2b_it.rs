use ferrux_blake2b::{BLOCK_LEN, Blake2b, MAX_KEY_LEN, blake2b_512};
use ferrux_types::Errno;

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let bytes = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = bytes.get(i.wrapping_mul(2)).copied().unwrap_or(b'0');
        let lo = bytes
            .get(i.wrapping_mul(2).wrapping_add(1))
            .copied()
            .unwrap_or(b'0');
        *slot = (nibble(hi) << 4) | nibble(lo);
    }
    out
}

const fn nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b.wrapping_sub(b'0'),
        b'a'..=b'f' => b.wrapping_sub(b'a').wrapping_add(10),
        b'A'..=b'F' => b.wrapping_sub(b'A').wrapping_add(10),
        _ => 0,
    }
}

#[test]
fn rfc7693_official_vectors() {
    let empty_expected: [u8; 64] = hex_to_bytes(
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
    );
    let abc_expected: [u8; 64] = hex_to_bytes(
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    );

    assert_eq!(blake2b_512(b""), empty_expected);
    assert_eq!(blake2b_512(b"abc"), abc_expected);
}

#[test]
fn streaming_chunk_invariance_and_block_boundaries() {
    // Exact 128-byte block boundary.
    let exact = [0x42u8; BLOCK_LEN];
    let oneshot_exact = blake2b_512(&exact);
    let mut h_exact = Blake2b::new();
    h_exact.update(exact.get(..31).unwrap_or(&[]));
    h_exact.update(exact.get(31..).unwrap_or(&[]));
    assert_eq!(h_exact.finalize(), oneshot_exact);

    // Multi-block (>128 bytes).
    let multi = [0xA5u8; 320];
    let oneshot_multi = blake2b_512(&multi);
    let mut h_multi = Blake2b::new();
    for chunk in multi.chunks(29) {
        h_multi.update(chunk);
    }
    assert_eq!(h_multi.finalize(), oneshot_multi);

    // Reset restores initial unkeyed state.
    let mut h_reset = Blake2b::new();
    h_reset.update(b"dirty");
    h_reset.reset();
    h_reset.update(b"abc");
    assert_eq!(h_reset.finalize(), blake2b_512(b"abc"));
}

#[test]
fn keyed_hashing_and_validation() {
    let too_long = [0u8; MAX_KEY_LEN + 1];
    assert!(matches!(Blake2b::new_keyed(&too_long), Err(Errno::Einval)));

    let empty_key = Blake2b::new_keyed(b"");
    assert!(empty_key.is_ok());
    if let Ok(mut h) = empty_key {
        h.update(b"abc");
        assert_eq!(h.finalize(), blake2b_512(b"abc"));
    }

    let k1 = Blake2b::new_keyed(b"secret-key-1");
    let k2 = Blake2b::new_keyed(b"secret-key-2");
    assert!(k1.is_ok() && k2.is_ok());
    if let (Ok(mut h1), Ok(mut h2)) = (k1, k2) {
        h1.update(b"payload");
        h2.update(b"payload");
        let d1 = h1.finalize();
        let d2 = h2.finalize();
        assert_ne!(d1, d2);
        assert_ne!(d1, blake2b_512(b"payload"));
    }
}
