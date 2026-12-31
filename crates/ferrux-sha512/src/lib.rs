//! Deterministic, zero-allocation FIPS 180-4 SHA-512 and SHA-384 cryptographic hashes.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Input block size for SHA-512 and SHA-384 in bytes (`128`).
pub const BLOCK_LEN: usize = 128;

/// Digest size for SHA-512 in bytes (`64`).
pub const SHA512_DIGEST_LEN: usize = 64;

/// Digest size for SHA-384 in bytes (`48`).
pub const SHA384_DIGEST_LEN: usize = 48;

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA384_IV: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

const K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

fn get_w(w: &[u64; 80], idx: usize) -> u64 {
    w.get(idx).copied().unwrap_or(0)
}

fn compress(h: &mut [u64; 8], block: &[u8; BLOCK_LEN]) {
    let mut w = [0u64; 80];
    for i in 0usize..16 {
        let start = i.wrapping_mul(8);
        let end = start.wrapping_add(8);
        if let (Some(dst), Some(slice)) = (w.get_mut(i), block.get(start..end))
            && let Ok(bytes) = <[u8; 8]>::try_from(slice)
        {
            *dst = u64::from_be_bytes(bytes);
        }
    }
    for i in 16usize..80 {
        let w15 = get_w(&w, i.wrapping_sub(15));
        let w2 = get_w(&w, i.wrapping_sub(2));
        let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
        let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
        let val = get_w(&w, i.wrapping_sub(16))
            .wrapping_add(s0)
            .wrapping_add(get_w(&w, i.wrapping_sub(7)))
            .wrapping_add(s1);
        if let Some(dst) = w.get_mut(i) {
            *dst = val;
        }
    }

    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];

    for i in 0..80 {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let ki = K.get(i).copied().unwrap_or(0);
        let wi = get_w(&w, i);
        let temp1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(ki)
            .wrapping_add(wi);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

#[derive(Clone, Debug)]
struct Core {
    h: [u64; 8],
    total_len: u128,
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
}

impl Core {
    const fn new(iv: [u64; 8]) -> Self {
        Self {
            h: iv,
            total_len: 0,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u128);
        while !input.is_empty() {
            let space = BLOCK_LEN.saturating_sub(self.buf_len);
            let take = if input.len() < space {
                input.len()
            } else {
                space
            };
            let end = self.buf_len.saturating_add(take);
            if let (Some(dst), Some(src)) = (self.buf.get_mut(self.buf_len..end), input.get(..take))
            {
                dst.copy_from_slice(src);
            }
            self.buf_len = end;
            input = input.get(take..).unwrap_or(&[]);
            if self.buf_len == BLOCK_LEN {
                compress(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }
    }

    fn finalize_words(mut self) -> [u64; 8] {
        let bit_len = self.total_len.wrapping_mul(8);
        if let Some(marker) = self.buf.get_mut(self.buf_len) {
            *marker = 0x80;
        }
        self.buf_len = self.buf_len.saturating_add(1);
        if self.buf_len > 112 {
            if let Some(tail) = self.buf.get_mut(self.buf_len..) {
                tail.fill(0);
            }
            compress(&mut self.h, &self.buf);
            self.buf.fill(0);
            self.buf_len = 0;
        }
        if let Some(tail) = self.buf.get_mut(self.buf_len..112) {
            tail.fill(0);
        }
        if let Some(len_dst) = self.buf.get_mut(112..128) {
            len_dst.copy_from_slice(&bit_len.to_be_bytes());
        }
        compress(&mut self.h, &self.buf);
        self.h
    }
}

fn write_words(words: &[u64], out: &mut [u8]) {
    for (i, &w) in words.iter().enumerate() {
        let start = i.wrapping_mul(8);
        let end = start.wrapping_add(8);
        if let Some(dst) = out.get_mut(start..end) {
            dst.copy_from_slice(&w.to_be_bytes());
        }
    }
}

/// Streaming FIPS 180-4 SHA-512 hasher.
#[derive(Clone, Debug)]
pub struct Sha512 {
    core: Core,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Create a new SHA-512 hasher.
    pub const fn new() -> Self {
        Self {
            core: Core::new(SHA512_IV),
        }
    }

    /// Reset this hasher to its initial SHA-512 state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Absorb `input` bytes into the hasher state.
    pub fn update(&mut self, input: &[u8]) {
        self.core.update(input);
    }

    /// Finalize and return the 64-byte SHA-512 digest.
    pub fn finalize(self) -> [u8; SHA512_DIGEST_LEN] {
        let words = self.core.finalize_words();
        let mut out = [0u8; SHA512_DIGEST_LEN];
        write_words(&words, &mut out);
        out
    }
}

/// Streaming FIPS 180-4 SHA-384 hasher.
#[derive(Clone, Debug)]
pub struct Sha384 {
    core: Core,
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384 {
    /// Create a new SHA-384 hasher.
    pub const fn new() -> Self {
        Self {
            core: Core::new(SHA384_IV),
        }
    }

    /// Reset this hasher to its initial SHA-384 state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Absorb `input` bytes into the hasher state.
    pub fn update(&mut self, input: &[u8]) {
        self.core.update(input);
    }

    /// Finalize and return the 48-byte SHA-384 digest.
    pub fn finalize(self) -> [u8; SHA384_DIGEST_LEN] {
        let words = self.core.finalize_words();
        let mut out = [0u8; SHA384_DIGEST_LEN];
        if let Some(first6) = words.get(..6) {
            write_words(first6, &mut out);
        }
        out
    }
}

/// Compute the one-shot SHA-512 digest of `data`.
pub fn sha512(data: &[u8]) -> [u8; SHA512_DIGEST_LEN] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// Compute the one-shot SHA-384 digest of `data`.
pub fn sha384(data: &[u8]) -> [u8; SHA384_DIGEST_LEN] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize()
}
