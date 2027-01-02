// SPDX-License-Identifier: GPL-2.0-or-later
//! Internet checksum helpers matching Linux `lib/checksum.c`.
//!
//! This port is little-endian, matching the KUnit vectors. Partial sums stay
//! 32-bit so callers can feed them back into `csum_partial` or
//! `csum_tcpudp_magic`.

/// Linux `csum_from32to16`.
#[must_use]
pub fn csum_from32to16(mut sum: u32) -> u16 {
    sum = sum.wrapping_add(sum.rotate_left(16));
    (sum >> 16) as u16
}

/// Linux `csum_fold`.
#[must_use]
pub fn csum_fold(csum: u32) -> u16 {
    let sum = csum;
    ((!sum).wrapping_sub(sum.rotate_right(16)) >> 16) as u16
}

/// Linux `csum_add`.
#[must_use]
pub fn csum_add(csum: u32, addend: u32) -> u32 {
    let res = csum.wrapping_add(addend);
    res.wrapping_add(u32::from(res < addend))
}

/// Linux `csum_sub`.
#[must_use]
pub fn csum_sub(csum: u32, addend: u32) -> u32 {
    csum_add(csum, !addend)
}

/// Linux `csum16_add`.
#[must_use]
pub fn csum16_add(csum: u16, addend: u16) -> u16 {
    let res = csum.wrapping_add(addend);
    res.wrapping_add(u16::from(res < addend))
}

/// Linux `csum16_sub`.
#[must_use]
pub fn csum16_sub(csum: u16, addend: u16) -> u16 {
    csum16_add(csum, !addend)
}

/// Linux `csum_shift`. Odd offsets rotate the sum by 8 bits.
#[must_use]
pub fn csum_shift(sum: u32, offset: i32) -> u32 {
    if offset & 1 != 0 {
        sum.rotate_right(8)
    } else {
        sum
    }
}

/// Linux `csum_block_add`.
#[must_use]
pub fn csum_block_add(csum: u32, csum2: u32, offset: i32) -> u32 {
    csum_add(csum, csum_shift(csum2, offset))
}

/// Linux `csum_block_sub`.
#[must_use]
pub fn csum_block_sub(csum: u32, csum2: u32, offset: i32) -> u32 {
    csum_block_add(csum, !csum2, offset)
}

fn do_csum(buff: &[u8]) -> u32 {
    let mut result = 0u32;
    let mut i = 0usize;
    let len = buff.len();
    if len >= 2 {
        if len >= 4 {
            let end = len & !3;
            let mut carry = 0u32;
            while i < end {
                let w = u32::from_le_bytes([buff[i], buff[i + 1], buff[i + 2], buff[i + 3]]);
                i += 4;
                result = result.wrapping_add(carry);
                result = result.wrapping_add(w);
                carry = u32::from(w > result);
            }
            result = result.wrapping_add(carry);
            result = (result & 0xffff) + (result >> 16);
        }
        if len & 2 != 0 {
            result = result.wrapping_add(u32::from(u16::from_le_bytes([buff[i], buff[i + 1]])));
            i += 2;
        }
    }
    if len & 1 != 0 {
        result = result.wrapping_add(u32::from(buff[i]));
    }
    u32::from(csum_from32to16(result))
}

/// Linux `csum_partial`.
#[must_use]
pub fn csum_partial(buff: &[u8], wsum: u32) -> u32 {
    let mut result = do_csum(buff);
    result = result.wrapping_add(wsum);
    if wsum > result {
        result = result.wrapping_add(1);
    }
    result
}

/// Linux `ip_compute_csum`.
#[must_use]
pub fn ip_compute_csum(buff: &[u8]) -> u16 {
    !do_csum(buff) as u16
}

/// Linux `ip_fast_csum`. `ihl` is the header length in 32-bit words.
#[must_use]
pub fn ip_fast_csum(iph: &[u8], ihl: u32) -> Option<u16> {
    let len = (ihl as usize).checked_mul(4)?;
    if iph.len() < len {
        return None;
    }
    Some(!do_csum(&iph[..len]) as u16)
}

fn from64to32(mut x: u64) -> u32 {
    x = (x & 0xffff_ffff) + (x >> 32);
    x = (x & 0xffff_ffff) + (x >> 32);
    x as u32
}

/// Linux `csum_tcpudp_nofold`. Addresses are native-endian `__be32` values.
#[must_use]
pub fn csum_tcpudp_nofold(saddr: u32, daddr: u32, len: u32, proto: u8, sum: u32) -> u32 {
    let mut s = u64::from(sum);
    s += u64::from(saddr);
    s += u64::from(daddr);
    s += (u64::from(proto) + u64::from(len)) << 8;
    from64to32(s)
}

/// Linux `csum_tcpudp_magic`.
#[must_use]
pub fn csum_tcpudp_magic(saddr: u32, daddr: u32, len: u32, proto: u8, sum: u32) -> u16 {
    csum_fold(csum_tcpudp_nofold(saddr, daddr, len, proto, sum))
}

fn add_with_carry(sum: &mut u32, addend: u32) {
    *sum = sum.wrapping_add(addend);
    *sum = sum.wrapping_add(u32::from(*sum < addend));
}

/// Linux `csum_ipv6_magic`. Addresses are 16-byte IPv6 addresses.
#[must_use]
pub fn csum_ipv6_magic(saddr: &[u8; 16], daddr: &[u8; 16], len: u32, proto: u8, csum: u32) -> u16 {
    let mut sum = csum;
    for chunk in saddr
        .as_chunks::<4>()
        .0
        .iter()
        .chain(daddr.as_chunks::<4>().0)
    {
        add_with_carry(&mut sum, u32::from_le_bytes(*chunk));
    }
    add_with_carry(&mut sum, len.to_be());
    add_with_carry(&mut sum, u32::from(proto).to_be());
    csum_fold(sum)
}

/// Linux `csum_replace2`.
#[must_use]
pub fn csum_replace2(sum: u16, old: u16, new: u16) -> u16 {
    !csum16_add(csum16_sub(!sum, old), new)
}

/// Linux `csum_replace4`.
#[must_use]
pub fn csum_replace4(sum: u16, from: u32, to: u32) -> u16 {
    let tmp = csum_sub(!u32::from(sum), from);
    csum_fold(csum_add(tmp, to))
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("checksum_kunit_data.rs");

    fn full_csum(buff: &[u8], sum: u32) -> u16 {
        csum_fold(csum_partial(buff, sum))
    }

    #[test]
    fn fixed_random_inputs_match_linux_kunit() {
        let mut tmp = [0u8; 512 + 64];
        for align in 0..tmp.len() {
            let copy_len = RANDOM_BUF.len().min(tmp.len() - align);
            tmp[align..align + copy_len].copy_from_slice(&RANDOM_BUF[..copy_len]);
            for len in 0..RANDOM_BUF.len() {
                if align + len >= tmp.len() {
                    break;
                }
                let result = full_csum(&tmp[align..align + len], RANDOM_INIT_SUM);
                assert_eq!(result, EXPECTED_RESULTS[len], "align {align} len {len}");
            }
        }
    }

    #[test]
    fn carry_inputs_match_linux_kunit() {
        let tmp = [0xffu8; 512 + 64];
        for align in 0..64 {
            for len in 0..512 {
                if align + len >= tmp.len() {
                    break;
                }
                let buf = &tmp[align..align + len];
                let odd = len & 1 != 0;
                assert_eq!(full_csum(buf, 0xffff_ffff), if odd { 0xff00 } else { 0 });
                let expec = if odd {
                    0xff00
                } else if len != 0 {
                    0
                } else {
                    0xffff
                };
                assert_eq!(full_csum(buf, 0), expec);
            }
        }
    }

    #[test]
    fn no_carry_inputs_match_linux_kunit() {
        let tmp = [0x04u8; 512];
        for len in 0..512 {
            let buf = &tmp[..len];
            let mut folded = csum_partial(buf, 0);
            folded = (folded & 0xffff) + (folded >> 16);
            folded = (folded & 0xffff) + (folded >> 16);
            let init = if len == 0 {
                0xffff_ffff
            } else {
                0xffff - (folded & 0xffff)
            };
            assert_eq!(full_csum(buf, init), 0);
            let bumped = if len == 0 { 0xffff } else { 0xfffe };
            assert_eq!(full_csum(buf, init.wrapping_add(1)), bumped);
        }
    }

    #[test]
    fn ip_fast_csum_matches_ip_compute_csum() {
        for ihl in 5..15 {
            for index in 0..181 {
                let len = ihl * 4;
                let got = ip_fast_csum(&RANDOM_BUF[index..], ihl as u32).unwrap();
                assert_eq!(got, ip_compute_csum(&RANDOM_BUF[index..index + len]));
            }
        }
        assert_eq!(
            ip_fast_csum(&RANDOM_BUF, 4),
            Some(ip_compute_csum(&RANDOM_BUF[..16]))
        );
        assert_eq!(ip_fast_csum(&RANDOM_BUF[..8], 5), None);
    }

    #[test]
    fn ipv6_magic_matches_linux_kunit() {
        for i in 0..200 {
            let mut saddr = [0u8; 16];
            let mut daddr = [0u8; 16];
            saddr.copy_from_slice(&RANDOM_BUF[i..i + 16]);
            daddr.copy_from_slice(&RANDOM_BUF[i + 16..i + 32]);
            let len = u32::from_le_bytes(RANDOM_BUF[i + 32..i + 36].try_into().unwrap());
            let proto = RANDOM_BUF[i + 36];
            let csum = u32::from_le_bytes(RANDOM_BUF[i + 37..i + 41].try_into().unwrap());
            assert_eq!(
                csum_ipv6_magic(&saddr, &daddr, len, proto, csum),
                EXPECTED_IPV6[i],
                "ipv6 case {i}"
            );
        }
    }

    #[test]
    fn add_shift_and_replace_helpers() {
        assert_eq!(csum_add(0xffff_ffff, 1), 1);
        assert_eq!(csum_sub(1, 1), 0xffff_ffff);
        assert_eq!(csum16_add(0xffff, 1), 1);
        assert_eq!(csum_shift(0x1122_3344, 0), 0x1122_3344);
        assert_eq!(csum_shift(0x1122_3344, 1), 0x4411_2233);
        let replaced = csum_replace2(0x1234, 0x1111, 0x2222);
        assert_eq!(csum_replace2(replaced, 0x2222, 0x1111), 0x1234);
        assert_eq!(
            csum_tcpudp_magic(0x0100_007f, 0x0100_007f, 8, 17, 0),
            csum_fold(csum_tcpudp_nofold(0x0100_007f, 0x0100_007f, 8, 17, 0))
        );
        // u32::MAX length + proto must not overflow u32 addition.
        let _ = csum_tcpudp_nofold(u32::MAX, u32::MAX, u32::MAX, 255, u32::MAX);
    }
}
