use ferrux_sha512::{BLOCK_LEN, Sha384, Sha512, sha384, sha512};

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

const MSG_112: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

#[test]
fn fips180_4_sha512_vectors() {
    let empty: [u8; 64] = hex_to_bytes(
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    );
    let abc: [u8; 64] = hex_to_bytes(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    let m112: [u8; 64] = hex_to_bytes(
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    );

    assert_eq!(sha512(b""), empty);
    assert_eq!(sha512(b"abc"), abc);
    assert_eq!(sha512(MSG_112), m112);
}

#[test]
fn fips180_4_sha384_vectors() {
    let empty: [u8; 48] = hex_to_bytes(
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
    );
    let abc: [u8; 48] = hex_to_bytes(
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    );
    let m112: [u8; 48] = hex_to_bytes(
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
    );

    assert_eq!(sha384(b""), empty);
    assert_eq!(sha384(b"abc"), abc);
    assert_eq!(sha384(MSG_112), m112);
}

#[test]
fn streaming_chunk_invariance_and_reset() {
    let data = [0x5Au8; BLOCK_LEN * 2 + 19];
    let expected512 = sha512(&data);
    let expected384 = sha384(&data);

    let mut h512 = Sha512::new();
    let mut h384 = Sha384::new();
    for chunk in data.chunks(17) {
        h512.update(chunk);
        h384.update(chunk);
    }
    assert_eq!(h512.finalize(), expected512);
    assert_eq!(h384.finalize(), expected384);

    // Exact 128-byte block boundary.
    let exact = [0x33u8; BLOCK_LEN];
    let mut h_exact = Sha512::new();
    h_exact.update(exact.get(..64).unwrap_or(&[]));
    h_exact.update(exact.get(64..).unwrap_or(&[]));
    assert_eq!(h_exact.finalize(), sha512(&exact));

    // Reset restores initial state.
    let mut hr = Sha512::new();
    hr.update(b"discard");
    hr.reset();
    hr.update(b"abc");
    assert_eq!(hr.finalize(), sha512(b"abc"));

    let mut hr384 = Sha384::new();
    hr384.update(b"discard");
    hr384.reset();
    hr384.update(b"abc");
    assert_eq!(hr384.finalize(), sha384(b"abc"));
}
