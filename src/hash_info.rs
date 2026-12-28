// SPDX-License-Identifier: GPL-2.0-or-later
//! Hash algorithm names and digest sizes matching Linux `lib/crypto/hash_info.c`.

/// Linux `enum hash_algo`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum HashAlgo {
    /// `HASH_ALGO_MD4`.
    Md4 = 0,
    /// `HASH_ALGO_MD5`.
    Md5 = 1,
    /// `HASH_ALGO_SHA1`.
    Sha1 = 2,
    /// `HASH_ALGO_RIPE_MD_160`.
    RipeMd160 = 3,
    /// `HASH_ALGO_SHA256`.
    Sha256 = 4,
    /// `HASH_ALGO_SHA384`.
    Sha384 = 5,
    /// `HASH_ALGO_SHA512`.
    Sha512 = 6,
    /// `HASH_ALGO_SHA224`.
    Sha224 = 7,
    /// `HASH_ALGO_RIPE_MD_128`.
    RipeMd128 = 8,
    /// `HASH_ALGO_RIPE_MD_256`.
    RipeMd256 = 9,
    /// `HASH_ALGO_RIPE_MD_320`.
    RipeMd320 = 10,
    /// `HASH_ALGO_WP_256`.
    Wp256 = 11,
    /// `HASH_ALGO_WP_384`.
    Wp384 = 12,
    /// `HASH_ALGO_WP_512`.
    Wp512 = 13,
    /// `HASH_ALGO_TGR_128`.
    Tgr128 = 14,
    /// `HASH_ALGO_TGR_160`.
    Tgr160 = 15,
    /// `HASH_ALGO_TGR_192`.
    Tgr192 = 16,
    /// `HASH_ALGO_SM3_256`.
    Sm3_256 = 17,
    /// `HASH_ALGO_STREEBOG_256`.
    Streebog256 = 18,
    /// `HASH_ALGO_STREEBOG_512`.
    Streebog512 = 19,
    /// `HASH_ALGO_SHA3_256`.
    Sha3_256 = 20,
    /// `HASH_ALGO_SHA3_384`.
    Sha3_384 = 21,
    /// `HASH_ALGO_SHA3_512`.
    Sha3_512 = 22,
}

/// Linux `HASH_ALGO__LAST`.
pub const HASH_ALGO_LAST: usize = 23;

/// Linux `hash_algo_name`.
pub const HASH_ALGO_NAME: [&str; HASH_ALGO_LAST] = [
    "md4",
    "md5",
    "sha1",
    "rmd160",
    "sha256",
    "sha384",
    "sha512",
    "sha224",
    "rmd128",
    "rmd256",
    "rmd320",
    "wp256",
    "wp384",
    "wp512",
    "tgr128",
    "tgr160",
    "tgr192",
    "sm3",
    "streebog256",
    "streebog512",
    "sha3-256",
    "sha3-384",
    "sha3-512",
];

/// Linux `hash_digest_size`.
pub const HASH_DIGEST_SIZE: [i32; HASH_ALGO_LAST] = [
    16, 16, 20, 20, 32, 48, 64, 28, 16, 32, 40, 32, 48, 64, 16, 20, 24, 32, 32, 64, 32, 48, 64,
];

/// Look up a Linux hash algorithm name.
#[must_use]
pub fn hash_algo_name(algo: HashAlgo) -> &'static str {
    HASH_ALGO_NAME[algo as usize]
}

/// Look up a Linux hash digest size.
#[must_use]
pub fn hash_digest_size(algo: HashAlgo) -> i32 {
    HASH_DIGEST_SIZE[algo as usize]
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALGOS: [HashAlgo; HASH_ALGO_LAST] = [
        HashAlgo::Md4,
        HashAlgo::Md5,
        HashAlgo::Sha1,
        HashAlgo::RipeMd160,
        HashAlgo::Sha256,
        HashAlgo::Sha384,
        HashAlgo::Sha512,
        HashAlgo::Sha224,
        HashAlgo::RipeMd128,
        HashAlgo::RipeMd256,
        HashAlgo::RipeMd320,
        HashAlgo::Wp256,
        HashAlgo::Wp384,
        HashAlgo::Wp512,
        HashAlgo::Tgr128,
        HashAlgo::Tgr160,
        HashAlgo::Tgr192,
        HashAlgo::Sm3_256,
        HashAlgo::Streebog256,
        HashAlgo::Streebog512,
        HashAlgo::Sha3_256,
        HashAlgo::Sha3_384,
        HashAlgo::Sha3_512,
    ];

    #[test]
    fn hash_info_matches_linux_tables() {
        assert_eq!(ALGOS.len(), HASH_ALGO_LAST);
        assert_eq!(HashAlgo::Sha3_512 as u32, 22);
        for (i, algo) in ALGOS.iter().enumerate() {
            assert_eq!(*algo as usize, i);
            assert_eq!(hash_algo_name(*algo), HASH_ALGO_NAME[i]);
            assert_eq!(hash_digest_size(*algo), HASH_DIGEST_SIZE[i]);
            assert!(!hash_algo_name(*algo).is_empty());
            assert!(hash_digest_size(*algo) > 0);
        }
        assert_eq!(hash_algo_name(HashAlgo::Md4), "md4");
        assert_eq!(hash_digest_size(HashAlgo::Md4), 16);
        assert_eq!(hash_algo_name(HashAlgo::Sha224), "sha224");
        assert_eq!(hash_digest_size(HashAlgo::Sha224), 28);
        assert_eq!(hash_algo_name(HashAlgo::Sm3_256), "sm3");
        assert_eq!(hash_algo_name(HashAlgo::Sha3_256), "sha3-256");
        assert_eq!(hash_digest_size(HashAlgo::Sha3_512), 64);
        assert_eq!(hash_digest_size(HashAlgo::RipeMd320), 40);
        assert_eq!(hash_digest_size(HashAlgo::Tgr192), 24);
    }
}
