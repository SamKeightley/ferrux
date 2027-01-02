// SPDX-License-Identifier: GPL-2.0-or-later
//! ML-DSA signature verification matching Linux `lib/crypto/mldsa.c`.
//!
//! Verification is pure ML-DSA with an empty context string. A valid signature
//! returns `Ok(())`. A malformed key or signature returns `EBADMSG`. A
//! well-formed signature that does not match returns `EKEYREJECTED`.

use crate::errno::Errno;
use crate::memneq::crypto_memneq;
use crate::sha3::{
    SHAKE128_BLOCK_SIZE, ShakeCtx, shake_squeeze, shake_update, shake128_init, shake256,
    shake256_init,
};

/// Linux `MLDSA44`.
pub const MLDSA44: i32 = 0;
/// Linux `MLDSA65`.
pub const MLDSA65: i32 = 1;
/// Linux `MLDSA87`.
pub const MLDSA87: i32 = 2;
/// Linux `MLDSA44_PUBLIC_KEY_SIZE`.
pub const MLDSA44_PUBLIC_KEY_SIZE: usize = 1312;
/// Linux `MLDSA65_PUBLIC_KEY_SIZE`.
pub const MLDSA65_PUBLIC_KEY_SIZE: usize = 1952;
/// Linux `MLDSA87_PUBLIC_KEY_SIZE`.
pub const MLDSA87_PUBLIC_KEY_SIZE: usize = 2592;
/// Linux `MLDSA44_SIGNATURE_SIZE`.
pub const MLDSA44_SIGNATURE_SIZE: usize = 2420;
/// Linux `MLDSA65_SIGNATURE_SIZE`.
pub const MLDSA65_SIGNATURE_SIZE: usize = 3309;
/// Linux `MLDSA87_SIGNATURE_SIZE`.
pub const MLDSA87_SIGNATURE_SIZE: usize = 4627;

const Q: i32 = 8_380_417;
const QINV_MOD_2_32: u32 = 58_728_449;
const N: usize = 256;
const D: u32 = 13;
const RHO_LEN: usize = 32;
const MAX_W1_ENCODED_LEN: usize = 192;
const MAX_L: usize = 7;
const MAX_K: usize = 8;

const ZETAS_TIMES_2_32: [i32; N] = [
    -4186625, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451,
    -359251, -2091905, 3119733, -2884855, 3111497, 2680103, 2725464, 1024112, -1079900, 3585928,
    -549488, -1119584, 2619752, -2108549, -2118186, -3859737, -1399561, -3277672, 1757237, -19422,
    4010497, 280005, 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439,
    -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299, -1699267, -1643818,
    3505694, -3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043,
    3900724, -2556880, 2071892, -2797779, -3930395, -1528703, -3677745, -3041255, -1452451,
    3475950, 2176455, -1585221, -1257611, 1939314, -4083598, -1000202, -3190144, -3157330,
    -3632928, 126922, 3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047,
    -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430, -3343383, 264944,
    508951, 3097992, 44288, -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728, 2389356,
    -210977, 759969, -1316856, 189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589,
    1341330, 1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961, 2091667,
    3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462, 266997, 2434439, -1235728,
    3513181, -3520352, -3759364, -1197226, -3193378, 900702, 1859098, 909542, 819034, 495491,
    -1613174, -43260, -522500, -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622,
    -3595838, 342297, 286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044, 2842341,
    2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974, -3767016, 1250494, 2635921,
    -3548272, -2994039, 1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100,
    1312455, 3306115, -1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880,
    3406031, -542412, -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993, -2013608,
    2432395, 2454455, -164721, 1957272, 3369112, 185531, -1207385, -3183426, 162844, 1616392,
    3014001, 810149, 1652634, -3694233, -1799107, -3038916, 3523897, 3866901, 269760, 2213111,
    -975884, 1717735, 472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646,
    -3833893, -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416,
    3919660, -48306, -1362209, 3937738, 1400424, -846154, 1976782,
];

struct Params {
    k: usize,
    l: usize,
    ctilde_len: usize,
    omega: usize,
    tau: usize,
    beta: i32,
    pk_len: usize,
    sig_len: usize,
    gamma1: i32,
}

const PARAMS: [Params; 3] = [
    Params {
        k: 4,
        l: 4,
        ctilde_len: 32,
        omega: 80,
        tau: 39,
        beta: 78,
        pk_len: MLDSA44_PUBLIC_KEY_SIZE,
        sig_len: MLDSA44_SIGNATURE_SIZE,
        gamma1: 1 << 17,
    },
    Params {
        k: 6,
        l: 5,
        ctilde_len: 48,
        omega: 55,
        tau: 49,
        beta: 196,
        pk_len: MLDSA65_PUBLIC_KEY_SIZE,
        sig_len: MLDSA65_SIGNATURE_SIZE,
        gamma1: 1 << 19,
    },
    Params {
        k: 8,
        l: 7,
        ctilde_len: 64,
        omega: 75,
        tau: 60,
        beta: 120,
        pk_len: MLDSA87_PUBLIC_KEY_SIZE,
        sig_len: MLDSA87_SIGNATURE_SIZE,
        gamma1: 1 << 19,
    },
];

#[derive(Clone, Copy)]
struct RingElem {
    x: [i32; N],
}

impl RingElem {
    const fn zero() -> Self {
        Self { x: [0; N] }
    }
}

fn le32(data: &[u8]) -> u32 {
    u32::from_le_bytes([data[0], data[1], data[2], data[3]])
}

fn le16(data: &[u8]) -> u16 {
    u16::from_le_bytes([data[0], data[1]])
}

fn le64(data: &[u8]) -> u64 {
    u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ])
}

/// Linux `Zq_mult`: `a * b * 2^-32 mod q`.
fn zq_mult(a: i32, b: i32) -> i32 {
    let c = i64::from(a) * i64::from(b);
    let d = (c as u32).wrapping_mul(QINV_MOD_2_32) as i32;
    let e = c - i64::from(d) * i64::from(Q);
    (e >> 32) as i32
}

fn ntt(w: &mut RingElem) {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < 256 {
            m += 1;
            let z = ZETAS_TIMES_2_32[m];
            for j in start..start + len {
                let t = zq_mult(z, w.x[j + len]);
                w.x[j + len] = w.x[j] - t;
                w.x[j] += t;
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn invntt_and_mul_2_32(w: &mut RingElem) {
    let mut m = 256usize;
    for coeff in &mut w.x {
        *coeff %= Q;
    }
    let mut len = 1usize;
    while len < 256 {
        let mut start = 0usize;
        while start < 256 {
            m -= 1;
            let z = -ZETAS_TIMES_2_32[m];
            for j in start..start + len {
                let t = w.x[j];
                w.x[j] = t + w.x[j + len];
                w.x[j + len] = zq_mult(z, t - w.x[j + len]);
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for coeff in &mut w.x {
        *coeff = zq_mult(*coeff, 41978);
        *coeff += (*coeff >> 31) & Q;
    }
}

fn decode_t1_elem(out: &mut RingElem, encoded: &[u8]) -> usize {
    let mut offset = 0usize;
    let mut j = 0usize;
    while j < N {
        let v = le32(&encoded[offset..]);
        out.x[j] = (((v) & 0x3ff) as i32) << D;
        out.x[j + 1] = (((v >> 10) & 0x3ff) as i32) << D;
        out.x[j + 2] = (((v >> 20) & 0x3ff) as i32) << D;
        out.x[j + 3] = (((v >> 30) | (u32::from(encoded[offset + 4]) << 2)) as i32) << D;
        j += 4;
        offset += 5;
    }
    ntt(out);
    offset
}

fn decode_z(z: &mut [RingElem], params: &Params, sig: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    for elem in z.iter_mut().take(params.l) {
        let mut j = 0usize;
        while j < N {
            if params.l == 4 {
                let v = le64(&sig[offset..]);
                elem.x[j] = (v & 0x3ffff) as i32;
                elem.x[j + 1] = ((v >> 18) & 0x3ffff) as i32;
                elem.x[j + 2] = ((v >> 36) & 0x3ffff) as i32;
                elem.x[j + 3] = ((v >> 54) | (u64::from(sig[offset + 8]) << 10)) as i32;
                offset += 9;
            } else {
                let v = le64(&sig[offset..]);
                elem.x[j] = (v & 0xfffff) as i32;
                elem.x[j + 1] = ((v >> 20) & 0xfffff) as i32;
                elem.x[j + 2] = ((v >> 40) & 0xfffff) as i32;
                elem.x[j + 3] = ((v >> 60) | (u64::from(le16(&sig[offset + 8..])) << 4)) as i32;
                offset += 10;
            }
            j += 4;
        }
        let limit = params.gamma1 - params.beta;
        for coeff in &mut elem.x {
            *coeff = params.gamma1 - *coeff;
            if *coeff <= -limit || *coeff >= limit {
                return None;
            }
        }
        ntt(elem);
    }
    Some(offset)
}

fn decode_hint_vector(h: &mut [u8], params: &Params, y: &[u8]) -> bool {
    let mut index = 0usize;
    h[..params.k * N].fill(0);
    for i in 0..params.k {
        let count = usize::from(y[params.omega + i]);
        let mut prev = -1i32;
        if count < index || count > params.omega {
            return false;
        }
        while index < count {
            let coeff = i32::from(y[index]);
            if prev >= coeff {
                return false;
            }
            prev = coeff;
            h[i * N + usize::from(y[index])] = 1;
            index += 1;
        }
    }
    y[index..params.omega].iter().all(|byte| *byte == 0)
}

fn sample_in_ball(c: &mut RingElem, seed: &[u8], tau: usize, shake: &mut ShakeCtx) {
    let mut signs_bytes = [0u8; 8];
    *shake = shake256_init();
    shake_update(shake, seed);
    shake_squeeze(shake, &mut signs_bytes);
    let mut signs = u64::from_le_bytes(signs_bytes);
    *c = RingElem::zero();
    for i in (N - tau)..N {
        let mut j;
        loop {
            let mut byte = [0u8; 1];
            shake_squeeze(shake, &mut byte);
            j = usize::from(byte[0]);
            if j <= i {
                break;
            }
        }
        c.x[i] = c.x[j];
        c.x[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}

fn rej_ntt_poly(out: &mut RingElem, rho: &[u8], row: u8, column: u8, shake: &mut ShakeCtx) {
    let mut block = [0u8; SHAKE128_BLOCK_SIZE + 1];
    *shake = shake128_init();
    shake_update(shake, rho);
    shake_update(shake, &[column, row]);
    let mut i = 0usize;
    while i < N {
        shake_squeeze(shake, &mut block[..SHAKE128_BLOCK_SIZE]);
        block[SHAKE128_BLOCK_SIZE] = 0;
        let mut j = 0usize;
        while j < SHAKE128_BLOCK_SIZE && i < N {
            let x = le32(&block[j..]) & 0x7f_ffff;
            if x < Q as u32 {
                out.x[i] = x as i32;
                i += 1;
            }
            j += 3;
        }
    }
}

/// Linux `mldsa_use_hint`.
pub fn mldsa_use_hint(h: u8, r: i32, gamma2: i32) -> i32 {
    let m = (Q - 1) / (2 * gamma2);
    if r >= Q - gamma2 {
        return if h == 0 { 0 } else { m - 1 };
    }
    let r1 = ((r + gamma2 - 1) as u32 / (2 * gamma2) as u32) as i32;
    if h == 0 {
        return r1;
    }
    if r > r1 * (2 * gamma2) {
        ((r1 + 1) as u32 % m as u32) as i32
    } else {
        ((r1 + m - 1) as u32 % m as u32) as i32
    }
}

fn encode_w1(out: &mut [u8; MAX_W1_ENCODED_LEN], w1: &RingElem, k: usize) -> usize {
    let mut pos = 0usize;
    if k == 4 {
        let mut j = 0usize;
        while j < N {
            let v = (w1.x[j] as u32)
                | ((w1.x[j + 1] as u32) << 6)
                | ((w1.x[j + 2] as u32) << 12)
                | ((w1.x[j + 3] as u32) << 18);
            out[pos] = v as u8;
            out[pos + 1] = (v >> 8) as u8;
            out[pos + 2] = (v >> 16) as u8;
            pos += 3;
            j += 4;
        }
    } else {
        let mut j = 0usize;
        while j < N {
            out[pos] = (w1.x[j] as u8) | ((w1.x[j + 1] as u8) << 4);
            pos += 1;
            j += 2;
        }
    }
    pos
}

/// Linux `mldsa_verify`. Pure ML-DSA with an empty context string.
pub fn mldsa_verify(alg: i32, sig: &[u8], msg: &[u8], pk: &[u8]) -> Result<(), Errno> {
    if alg != MLDSA44 && alg != MLDSA65 && alg != MLDSA87 {
        return Err(Errno::Inval);
    }
    let params = &PARAMS[alg as usize];
    if pk.len() != params.pk_len || sig.len() != params.sig_len {
        return Err(Errno::Badmsg);
    }

    let mut shake = shake256_init();
    let mut a_shake = shake128_init();
    let mut z = [RingElem::zero(); MAX_L];
    let mut h = [0u8; MAX_K * N];
    let mut c = RingElem::zero();
    let mut tmp;
    let mut a = RingElem::zero();
    let mut t1_scaled = RingElem::zero();
    let mut w1_encoded = [0u8; MAX_W1_ENCODED_LEN];
    let mut tr = [0u8; 64];
    let mut mu = [0u8; 64];
    let mut ctildeprime = [0u8; 64];

    let ctilde = &sig[..params.ctilde_len];
    let z_len = decode_z(&mut z, params, &sig[params.ctilde_len..]).ok_or(Errno::Badmsg)?;
    if !decode_hint_vector(&mut h, params, &sig[params.ctilde_len + z_len..]) {
        return Err(Errno::Badmsg);
    }

    sample_in_ball(&mut c, ctilde, params.tau, &mut shake);
    ntt(&mut c);

    shake256(pk, &mut tr);
    shake = shake256_init();
    shake_update(&mut shake, &tr);
    shake_update(&mut shake, &[0, 0]);
    shake_update(&mut shake, msg);
    shake_squeeze(&mut shake, &mut mu);

    shake = shake256_init();
    shake_update(&mut shake, &mu);

    let mut t1_offset = RHO_LEN;
    let gamma2 = if params.k == 4 {
        (Q - 1) / 88
    } else {
        (Q - 1) / 32
    };
    for i in 0..params.k {
        tmp = RingElem::zero();
        for (j, z_elem) in z.iter().enumerate().take(params.l) {
            rej_ntt_poly(&mut a, &pk[..RHO_LEN], i as u8, j as u8, &mut a_shake);
            for n in 0..N {
                tmp.x[n] += zq_mult(a.x[n], z_elem.x[n]);
            }
        }
        t1_offset += decode_t1_elem(&mut t1_scaled, &pk[t1_offset..]);
        for n in 0..N {
            tmp.x[n] -= zq_mult(c.x[n], t1_scaled.x[n]);
        }
        invntt_and_mul_2_32(&mut tmp);
        for n in 0..N {
            tmp.x[n] = mldsa_use_hint(h[i * N + n], tmp.x[n], gamma2);
        }
        let w1_len = encode_w1(&mut w1_encoded, &tmp, params.k);
        shake_update(&mut shake, &w1_encoded[..w1_len]);
    }

    shake_squeeze(&mut shake, &mut ctildeprime[..params.ctilde_len]);
    if crypto_memneq(&ctildeprime[..params.ctilde_len], ctilde, params.ctilde_len) != 0 {
        return Err(Errno::Keyrejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("mldsa_kunit_data.rs");

    fn verify_ok(alg: i32, sig: &[u8], msg: &[u8], pk: &[u8]) {
        assert_eq!(mldsa_verify(alg, sig, msg, pk), Ok(()));
    }

    fn check_vector(alg: i32, sig: &[u8], msg: &[u8], pk: &[u8]) {
        let params = &PARAMS[alg as usize];
        let gamma1 = params.gamma1;
        let beta = params.beta;
        let omega = params.omega;
        let k = params.k;
        verify_ok(alg, sig, msg, pk);
        assert_eq!(
            mldsa_verify(alg, &sig[..sig.len() - 1], msg, pk),
            Err(Errno::Badmsg)
        );
        let mut long_sig = [0u8; MLDSA87_SIGNATURE_SIZE + 1];
        long_sig[..sig.len()].copy_from_slice(sig);
        assert_eq!(
            mldsa_verify(alg, &long_sig[..sig.len() + 1], msg, pk),
            Err(Errno::Badmsg)
        );
        assert_eq!(
            mldsa_verify(alg, sig, msg, &pk[..pk.len() - 1]),
            Err(Errno::Badmsg)
        );
        let mut long_pk = [0u8; MLDSA87_PUBLIC_KEY_SIZE + 1];
        long_pk[..pk.len()].copy_from_slice(pk);
        assert_eq!(
            mldsa_verify(alg, sig, msg, &long_pk[..pk.len() + 1]),
            Err(Errno::Badmsg)
        );
        assert_eq!(
            mldsa_verify(alg, sig, &msg[..msg.len() - 1], pk),
            Err(Errno::Keyrejected)
        );

        let lambda = match alg {
            MLDSA44 => 128,
            MLDSA65 => 192,
            _ => 256,
        };
        let mut mutated = [0u8; MLDSA87_SIGNATURE_SIZE];
        mutated[..sig.len()].copy_from_slice(sig);
        let z_off = lambda / 4;
        let z_data = le32(&mutated[z_off..]);
        let mask = ((gamma1 as u32) << 1) - 1;
        for coeff in [-gamma1 + 1, -(gamma1 - beta), gamma1, gamma1 - beta] {
            let encoded = (gamma1 - coeff) as u32;
            let word = (z_data & !mask) | (mask & encoded);
            mutated[z_off..z_off + 4].copy_from_slice(&word.to_le_bytes());
            assert_eq!(
                mldsa_verify(alg, &mutated[..sig.len()], msg, pk),
                Err(Errno::Badmsg)
            );
        }
        for coeff in [-(gamma1 - beta - 1), 0, gamma1 - beta - 1] {
            let encoded = (gamma1 - coeff) as u32;
            let word = (z_data & !mask) | (mask & encoded);
            mutated[z_off..z_off + 4].copy_from_slice(&word.to_le_bytes());
            assert_eq!(
                mldsa_verify(alg, &mutated[..sig.len()], msg, pk),
                Err(Errno::Keyrejected)
            );
        }

        mutated[..sig.len()].copy_from_slice(sig);
        let hint = sig.len() - omega - k;
        mutated[hint + omega + k - 1] = (omega + 1) as u8;
        assert_eq!(
            mldsa_verify(alg, &mutated[..sig.len()], msg, pk),
            Err(Errno::Badmsg)
        );
        mutated[..sig.len()].copy_from_slice(sig);
        assert!(mutated[hint + omega + k - 2] >= 1);
        mutated[hint + omega + k - 1] = mutated[hint + omega + k - 2] - 1;
        assert_eq!(
            mldsa_verify(alg, &mutated[..sig.len()], msg, pk),
            Err(Errno::Badmsg)
        );
        mutated[..sig.len()].copy_from_slice(sig);
        assert!(mutated[hint + omega] >= 2);
        mutated.swap(hint, hint + 1);
        assert_eq!(
            mldsa_verify(alg, &mutated[..sig.len()], msg, pk),
            Err(Errno::Badmsg)
        );
        mutated[..sig.len()].copy_from_slice(sig);
        assert!((mutated[hint + omega + k - 1] as usize) < omega);
        mutated[hint + omega - 1] = 0xff;
        assert_eq!(
            mldsa_verify(alg, &mutated[..sig.len()], msg, pk),
            Err(Errno::Badmsg)
        );

        let mut state = 0x1234_5678u32;
        let mut next = || {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            state
        };
        let mut msg_buf = [0u8; 64];
        msg_buf.copy_from_slice(msg);
        let mut pk_buf = [0u8; MLDSA87_PUBLIC_KEY_SIZE];
        pk_buf[..pk.len()].copy_from_slice(pk);
        mutated[..sig.len()].copy_from_slice(sig);
        for _ in 0..200 {
            let pos = (next() as usize) % sig.len();
            let bit = 1u8 << (next() % 8);
            mutated[pos] ^= bit;
            assert_ne!(mldsa_verify(alg, &mutated[..sig.len()], msg, pk), Ok(()));
            mutated[pos] ^= bit;
        }
        for _ in 0..200 {
            let pos = (next() as usize) % msg.len();
            let bit = 1u8 << (next() % 8);
            msg_buf[pos] ^= bit;
            assert_ne!(mldsa_verify(alg, sig, &msg_buf, pk), Ok(()));
            msg_buf[pos] ^= bit;
        }
        for _ in 0..200 {
            let pos = (next() as usize) % pk.len();
            let bit = 1u8 << (next() % 8);
            pk_buf[pos] ^= bit;
            assert_ne!(mldsa_verify(alg, sig, msg, &pk_buf[..pk.len()]), Ok(()));
            pk_buf[pos] ^= bit;
        }
        verify_ok(alg, &mutated[..sig.len()], &msg_buf, &pk_buf[..pk.len()]);
    }

    #[test]
    fn mldsa44_matches_linux_kunit() {
        check_vector(MLDSA44, &MLDSA44_SIG, &MLDSA44_MSG, &MLDSA44_PK);
    }

    #[test]
    fn mldsa65_matches_linux_kunit() {
        check_vector(MLDSA65, &MLDSA65_SIG, &MLDSA65_MSG, &MLDSA65_PK);
    }

    #[test]
    fn mldsa87_matches_linux_kunit() {
        check_vector(MLDSA87, &MLDSA87_SIG, &MLDSA87_MSG, &MLDSA87_PK);
    }

    fn mod_q(mut a: i32, m: i32) -> i32 {
        a %= m;
        if a < 0 {
            a += m;
        }
        a
    }

    fn use_hint_ref(h: u8, r: i32, gamma2: i32) -> i32 {
        let m = (Q - 1) / (2 * gamma2);
        let rplus = mod_q(r, Q);
        let mut r0 = mod_q(rplus, 2 * gamma2);
        if r0 > gamma2 {
            r0 -= 2 * gamma2;
        }
        let r1 = if rplus - r0 == Q - 1 {
            r0 -= 1;
            0
        } else {
            (rplus - r0) / (2 * gamma2)
        };
        if h == 1 && r0 > 0 {
            mod_q(r1 + 1, m)
        } else if h == 1 && r0 <= 0 {
            mod_q(r1 - 1, m)
        } else {
            r1
        }
    }

    #[test]
    fn mldsa_use_hint_matches_fips_reference() {
        for div in [88, 32] {
            let gamma2 = (Q - 1) / div;
            for h in 0..2u8 {
                for r in 0..Q {
                    assert_eq!(mldsa_use_hint(h, r, gamma2), use_hint_ref(h, r, gamma2));
                }
            }
        }
    }

    #[test]
    fn mldsa_rejects_invalid_alg() {
        assert_eq!(mldsa_verify(MLDSA44 - 1, &[], &[], &[]), Err(Errno::Inval));
        assert_eq!(mldsa_verify(MLDSA87 + 1, &[], &[], &[]), Err(Errno::Inval));
    }
}
