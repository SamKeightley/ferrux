#![forbid(unsafe_code)]

use ferrux_csprng::{
    BLOCK_LEN, ChaCha20Csprng, CsprngError, GRND_NONBLOCK, GRND_RANDOM, KEY_LEN, NONCE_LEN,
    chacha20_block, chacha20_quarter_round,
};
use ferrux_traits::EntropySource;
use ferrux_types::Errno;

#[test]
fn rfc8439_vectors_match_end_to_end() {
    let mut a = 0x1111_1111u32;
    let mut b = 0x0102_0304u32;
    let mut c = 0x9b8d_6f43u32;
    let mut d = 0x0123_4567u32;
    chacha20_quarter_round(&mut a, &mut b, &mut c, &mut d);
    assert_eq!(
        (a, b, c, d),
        (0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb)
    );

    let key: [u8; KEY_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce: [u8; NONCE_LEN] = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected: [u8; BLOCK_LEN] = [
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71,
        0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4,
        0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9,
        0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8,
        0xa2, 0x50, 0x3c, 0x4e,
    ];
    assert_eq!(chacha20_block(&key, 1, &nonce), expected);
}

#[test]
fn deterministic_reproducibility_and_chunking_invariance() {
    let seed = b"ferrux-deterministic-seed-v1";
    let mut a = ChaCha20Csprng::new();
    let mut b = ChaCha20Csprng::new();
    assert_eq!(a.seed(seed), Ok(()));
    assert_eq!(b.seed(seed), Ok(()));
    assert_eq!(a.hash_state(), b.hash_state());

    let mut out_whole = [0u8; 200];
    assert_eq!(a.fill_bytes(&mut out_whole), Ok(()));

    let mut out_chunked = [0u8; 200];
    let mut pos = 0usize;
    for chunk_size in [13usize, 1, 64, 37, 85] {
        let end = pos.saturating_add(chunk_size);
        if let Some(slice) = out_chunked.get_mut(pos..end) {
            assert_eq!(b.fill_bytes(slice), Ok(()));
        }
        pos = end;
    }
    assert_eq!(out_whole, out_chunked);
    assert_eq!(a.hash_state(), b.hash_state());
    assert_eq!(a.bytes_generated(), 200);
}

#[test]
fn reseed_causes_divergence_and_updates_snapshot_hash() {
    let seed = b"base-entropy-pool";
    let mut a = ChaCha20Csprng::new();
    let mut b = ChaCha20Csprng::new();
    assert_eq!(a.seed(seed), Ok(()));
    assert_eq!(b.seed(seed), Ok(()));

    let mut warm_a = [0u8; 32];
    let mut warm_b = [0u8; 32];
    assert_eq!(a.fill_bytes(&mut warm_a), Ok(()));
    assert_eq!(b.fill_bytes(&mut warm_b), Ok(()));
    assert_eq!(warm_a, warm_b);

    let pre_hash = a.hash_state();
    assert_eq!(a.reseed(b"extra-entropy-event"), Ok(()));
    assert_ne!(a.hash_state(), pre_hash);
    assert_eq!(a.reseed_count(), 2);

    let mut post_a = [0u8; 64];
    let mut post_b = [0u8; 64];
    assert_eq!(a.fill_bytes(&mut post_a), Ok(()));
    assert_eq!(b.fill_bytes(&mut post_b), Ok(()));
    assert_ne!(post_a, post_b);
}

#[test]
fn snapshot_restore_replays_identical_stream() {
    let mut rng = ChaCha20Csprng::new();
    assert_eq!(rng.seed(b"snapshot-seed"), Ok(()));

    let mut prefix = [0u8; 40];
    assert_eq!(rng.fill_bytes(&mut prefix), Ok(()));

    let snap = rng.snapshot();
    let snap_hash = rng.hash_state();

    let mut expected = [0u8; 96];
    assert_eq!(rng.getrandom(&mut expected, GRND_NONBLOCK), Ok(96));

    let mut restored = ChaCha20Csprng::from_snapshot(snap);
    assert_eq!(restored.hash_state(), snap_hash);
    let mut actual = [0u8; 96];
    assert_eq!(restored.getrandom(&mut actual, GRND_RANDOM), Ok(96));
    assert_eq!(actual, expected);
}

#[test]
fn unseeded_and_empty_entropy_errors() {
    let mut rng = ChaCha20Csprng::new();
    assert!(!rng.is_seeded());
    assert_eq!(rng.seed(b""), Err(CsprngError::EmptyEntropy));
    assert_eq!(rng.reseed(b""), Err(CsprngError::EmptyEntropy));

    let mut buf = [0u8; 32];
    assert_eq!(rng.fill_bytes(&mut buf), Err(CsprngError::Unseeded));
    assert_eq!(
        rng.getrandom(&mut buf, GRND_NONBLOCK),
        Err(CsprngError::Unseeded)
    );
    assert_eq!(
        rng.getrandom(&mut buf, GRND_RANDOM),
        Err(CsprngError::Unseeded)
    );
    assert_eq!(CsprngError::Unseeded.to_errno(), Errno::Eagain);
    assert_eq!(CsprngError::EmptyEntropy.to_errno(), Errno::Einval);
}

#[test]
fn empty_output_succeeds_when_seeded() {
    let mut rng = ChaCha20Csprng::new();
    assert_eq!(rng.seed(b"ok"), Ok(()));
    let mut empty = [0u8; 0];
    assert_eq!(rng.getrandom(&mut empty, 0), Ok(0));
    assert_eq!(rng.bytes_generated(), 0);
}

#[test]
fn fast_key_erasure_overwrites_key_and_scrubs_emitted_bytes() -> Result<(), CsprngError> {
    let mut rng = ChaCha20Csprng::from_seed(b"fast-key-erasure-seed")?;
    let initial_key = rng.snapshot().key;

    let mut out = [0u8; 16];
    rng.fill_bytes(&mut out)?;

    // Active key must have been immediately overwritten (fast key erasure).
    let after = rng.snapshot();
    assert_ne!(after.key, initial_key);
    // First 32 bytes (new key portion) and already-emitted 16 bytes must be scrubbed to zero.
    assert_eq!(after.block_buf.get(..48), Some([0u8; 48].as_slice()));
    Ok(())
}

#[test]
fn full_64_byte_pool_affects_derived_key_and_output() -> Result<(), CsprngError> {
    // Flipping a single bit in byte 60 of a 64-byte seed (past byte 48) must change output.
    let seed_a = [0x11u8; 64];
    let mut seed_b = [0x11u8; 64];
    if let Some(b) = seed_b.get_mut(60) {
        *b ^= 0x01;
    }

    let mut a = ChaCha20Csprng::from_seed(&seed_a)?;
    let mut b = ChaCha20Csprng::from_seed(&seed_b)?;
    assert_ne!(a.snapshot().key, b.snapshot().key);

    let mut out_a = [0u8; 32];
    let mut out_b = [0u8; 32];
    a.fill_bytes(&mut out_a)?;
    b.fill_bytes(&mut out_b)?;
    assert_ne!(out_a, out_b);
    Ok(())
}

#[test]
fn grnd_insecure_and_random_combined_rejected() -> Result<(), CsprngError> {
    use ferrux_csprng::{GRND_INSECURE, GetRandomFlags};

    let combined = GRND_INSECURE | GRND_RANDOM;
    assert_eq!(
        GetRandomFlags::from_raw(combined),
        Err(CsprngError::InvalidFlags(combined))
    );
    let mut rng = ChaCha20Csprng::from_seed(b"flags-seed")?;
    let mut buf = [0u8; 8];
    assert_eq!(
        rng.getrandom(&mut buf, combined),
        Err(CsprngError::InvalidFlags(combined))
    );
    assert_eq!(
        rng.getrandom(&mut buf, combined | GRND_NONBLOCK),
        Err(CsprngError::InvalidFlags(combined | GRND_NONBLOCK))
    );
    // Individual flags still accepted.
    assert_eq!(rng.getrandom(&mut buf, GRND_INSECURE), Ok(8));
    assert_eq!(rng.getrandom(&mut buf, GRND_RANDOM), Ok(8));
    Ok(())
}

#[test]
fn entropy_source_trait_object_dispatch() -> Result<(), Errno> {
    let mut rng = ChaCha20Csprng::new();
    let mut buf = [0u8; 32];
    {
        let src: &mut dyn EntropySource = &mut rng;
        assert_eq!(src.fill_entropy(&mut buf), Err(Errno::Eagain));
    }

    let mut direct = ChaCha20Csprng::new();
    rng.seed(b"trait-dispatch-seed")
        .map_err(CsprngError::to_errno)?;
    direct
        .seed(b"trait-dispatch-seed")
        .map_err(CsprngError::to_errno)?;

    let mut expected = [0u8; 32];
    direct
        .fill_bytes(&mut expected)
        .map_err(CsprngError::to_errno)?;

    let src: &mut dyn EntropySource = &mut rng;
    src.fill_entropy(&mut buf)?;
    assert_eq!(buf, expected);
    Ok(())
}
