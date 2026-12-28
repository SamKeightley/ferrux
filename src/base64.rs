// SPDX-License-Identifier: GPL-2.0-only
//! Base64 helpers matching Linux `lib/base64.c`.

use crate::errno::Errno;

/// Linux `enum base64_variant`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Base64Variant {
    /// RFC 4648 standard alphabet (`+/`).
    Std,
    /// RFC 4648 URL-safe alphabet (`-_`).
    UrlSafe,
    /// RFC 3501 IMAP alphabet (`+,`).
    Imap,
}

const TABLES: [&[u8; 64]; 3] = [
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,",
];

fn table(variant: Base64Variant) -> &'static [u8; 64] {
    match variant {
        Base64Variant::Std => TABLES[0],
        Base64Variant::UrlSafe => TABLES[1],
        Base64Variant::Imap => TABLES[2],
    }
}

fn rev(variant: Base64Variant, c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        _ => match (variant, c) {
            (Base64Variant::Std | Base64Variant::Imap, b'+') => Some(62),
            (Base64Variant::Std, b'/') => Some(63),
            (Base64Variant::UrlSafe, b'-') => Some(62),
            (Base64Variant::UrlSafe, b'_') => Some(63),
            (Base64Variant::Imap, b',') => Some(63),
            _ => None,
        },
    }
}

/// Linux `BASE64_CHARS`. Encoded length with padding.
#[must_use]
pub const fn base64_chars(nbytes: usize) -> usize {
    nbytes.div_ceil(3) * 4
}

fn encoded_len(nbytes: usize, padding: bool) -> usize {
    let full = (nbytes / 3) * 4;
    match nbytes % 3 {
        0 => full,
        1 if padding => full + 4,
        1 => full + 2,
        _ if padding => full + 4,
        _ => full + 3,
    }
}

/// Linux `base64_encode`. Writes no trailing NUL. A short destination returns
/// [`Errno::Inval`].
pub fn base64_encode(
    src: &[u8],
    dst: &mut [u8],
    padding: bool,
    variant: Base64Variant,
) -> Result<usize, Errno> {
    let need = encoded_len(src.len(), padding);
    if dst.len() < need {
        return Err(Errno::Inval);
    }
    let alphabet = table(variant);
    let mut si = 0;
    let mut di = 0;
    let mut srclen = src.len();

    while srclen >= 3 {
        let ac =
            (u32::from(src[si]) << 16) | (u32::from(src[si + 1]) << 8) | u32::from(src[si + 2]);
        dst[di] = alphabet[(ac >> 18) as usize];
        dst[di + 1] = alphabet[((ac >> 12) & 0x3f) as usize];
        dst[di + 2] = alphabet[((ac >> 6) & 0x3f) as usize];
        dst[di + 3] = alphabet[(ac & 0x3f) as usize];
        si += 3;
        di += 4;
        srclen -= 3;
    }

    match srclen {
        2 => {
            let ac = (u32::from(src[si]) << 16) | (u32::from(src[si + 1]) << 8);
            dst[di] = alphabet[(ac >> 18) as usize];
            dst[di + 1] = alphabet[((ac >> 12) & 0x3f) as usize];
            dst[di + 2] = alphabet[((ac >> 6) & 0x3f) as usize];
            di += 3;
            if padding {
                dst[di] = b'=';
                di += 1;
            }
        }
        1 => {
            let ac = u32::from(src[si]) << 16;
            dst[di] = alphabet[(ac >> 18) as usize];
            dst[di + 1] = alphabet[((ac >> 12) & 0x3f) as usize];
            di += 2;
            if padding {
                dst[di] = b'=';
                dst[di + 1] = b'=';
                di += 2;
            }
        }
        _ => {}
    }
    Ok(di)
}

fn decode_tail(
    src: &[u8],
    dst: &mut [u8],
    written: usize,
    variant: Base64Variant,
    srclen: usize,
) -> Result<usize, Errno> {
    if srclen == 0 {
        return Ok(written);
    }
    if srclen == 1 {
        return Err(Errno::Inval);
    }
    let v0 = rev(variant, src[0]).ok_or(Errno::Inval)?;
    let v1 = rev(variant, src[1]).ok_or(Errno::Inval)?;
    let mut val = (u32::from(v0) << 12) | (u32::from(v1) << 6);
    if srclen == 2 {
        if val & 0x3ff != 0 {
            return Err(Errno::Inval);
        }
        if written >= dst.len() {
            return Err(Errno::Inval);
        }
        dst[written] = (val >> 10) as u8;
        Ok(written + 1)
    } else {
        let v2 = rev(variant, src[2]).ok_or(Errno::Inval)?;
        val |= u32::from(v2);
        if val & 0x3 != 0 {
            return Err(Errno::Inval);
        }
        if written + 1 >= dst.len() {
            return Err(Errno::Inval);
        }
        dst[written] = (val >> 10) as u8;
        dst[written + 1] = (val >> 2) as u8;
        Ok(written + 2)
    }
}

/// Linux `base64_decode`. Invalid input or a short destination returns
/// [`Errno::Inval`]. Linux returns `-1` for invalid input.
pub fn base64_decode(
    src: &[u8],
    dst: &mut [u8],
    padding: bool,
    variant: Base64Variant,
) -> Result<usize, Errno> {
    let mut s = 0;
    let mut bp = 0;
    let mut srclen = src.len();
    let mut padding = padding;

    while srclen >= 4 {
        let mapped = (
            rev(variant, src[s]),
            rev(variant, src[s + 1]),
            rev(variant, src[s + 2]),
            rev(variant, src[s + 3]),
        );

        let (c0, c1, c2, c3) = match mapped {
            (Some(c0), Some(c1), Some(c2), Some(c3)) => (c0, c1, c2, c3),
            _ => {
                if !padding || srclen != 4 || src[s + 3] != b'=' {
                    return Err(Errno::Inval);
                }
                padding = false;
                srclen = if src[s + 2] == b'=' { 2 } else { 3 };
                break;
            }
        };

        let val =
            (u32::from(c0) << 18) | (u32::from(c1) << 12) | (u32::from(c2) << 6) | u32::from(c3);
        if bp + 2 >= dst.len() {
            return Err(Errno::Inval);
        }
        dst[bp] = (val >> 16) as u8;
        dst[bp + 1] = (val >> 8) as u8;
        dst[bp + 2] = val as u8;
        bp += 3;
        s += 4;
        srclen -= 4;
    }

    if srclen == 0 {
        return Ok(bp);
    }
    if padding {
        return Err(Errno::Inval);
    }
    decode_tail(&src[s..], dst, bp, variant, srclen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_ok(src: &[u8], expected: &[u8], padding: bool, variant: Base64Variant) {
        let mut buf = [0u8; 128];
        let n = base64_encode(src, &mut buf, padding, variant).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(&buf[..n], expected);
    }

    fn decode_ok(src: &[u8], expected: &[u8], padding: bool, variant: Base64Variant) {
        let mut buf = [0u8; 128];
        let n = base64_decode(src, &mut buf, padding, variant).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(&buf[..n], expected);
    }

    fn decode_err(src: &[u8], padding: bool, variant: Base64Variant) {
        let mut buf = [0u8; 64];
        assert_eq!(
            base64_decode(src, &mut buf, padding, variant),
            Err(Errno::Inval)
        );
    }

    #[test]
    fn std_encode_matches_linux_kunit() {
        encode_ok(b"", b"", true, Base64Variant::Std);
        encode_ok(b"f", b"Zg==", true, Base64Variant::Std);
        encode_ok(b"fo", b"Zm8=", true, Base64Variant::Std);
        encode_ok(b"foo", b"Zm9v", true, Base64Variant::Std);
        encode_ok(b"foob", b"Zm9vYg==", true, Base64Variant::Std);
        encode_ok(b"fooba", b"Zm9vYmE=", true, Base64Variant::Std);
        encode_ok(b"foobar", b"Zm9vYmFy", true, Base64Variant::Std);
        encode_ok(
            b"Hello, world!",
            b"SGVsbG8sIHdvcmxkIQ==",
            true,
            Base64Variant::Std,
        );
        encode_ok(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
            true,
            Base64Variant::Std,
        );
        encode_ok(
            b"abcdefghijklmnopqrstuvwxyz",
            b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
            true,
            Base64Variant::Std,
        );
        encode_ok(
            b"0123456789+/",
            b"MDEyMzQ1Njc4OSsv",
            true,
            Base64Variant::Std,
        );

        encode_ok(b"", b"", false, Base64Variant::Std);
        encode_ok(b"f", b"Zg", false, Base64Variant::Std);
        encode_ok(b"fo", b"Zm8", false, Base64Variant::Std);
        encode_ok(b"foo", b"Zm9v", false, Base64Variant::Std);
        encode_ok(b"foob", b"Zm9vYg", false, Base64Variant::Std);
        encode_ok(b"fooba", b"Zm9vYmE", false, Base64Variant::Std);
        encode_ok(b"foobar", b"Zm9vYmFy", false, Base64Variant::Std);
        encode_ok(
            b"Hello, world!",
            b"SGVsbG8sIHdvcmxkIQ",
            false,
            Base64Variant::Std,
        );
        encode_ok(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo",
            false,
            Base64Variant::Std,
        );
        encode_ok(
            b"abcdefghijklmnopqrstuvwxyz",
            b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
            false,
            Base64Variant::Std,
        );
        encode_ok(
            b"0123456789+/",
            b"MDEyMzQ1Njc4OSsv",
            false,
            Base64Variant::Std,
        );
    }

    #[test]
    fn std_decode_matches_linux_kunit() {
        decode_ok(b"", b"", true, Base64Variant::Std);
        decode_ok(b"Zg==", b"f", true, Base64Variant::Std);
        decode_ok(b"Zm8=", b"fo", true, Base64Variant::Std);
        decode_ok(b"Zm9v", b"foo", true, Base64Variant::Std);
        decode_ok(b"Zm9vYg==", b"foob", true, Base64Variant::Std);
        decode_ok(b"Zm9vYmE=", b"fooba", true, Base64Variant::Std);
        decode_ok(b"Zm9vYmFy", b"foobar", true, Base64Variant::Std);
        decode_ok(
            b"SGVsbG8sIHdvcmxkIQ==",
            b"Hello, world!",
            true,
            Base64Variant::Std,
        );
        decode_ok(
            b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            true,
            Base64Variant::Std,
        );
        decode_ok(
            b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
            b"abcdefghijklmnopqrstuvwxyz",
            true,
            Base64Variant::Std,
        );

        decode_err(b"Zg=!", true, Base64Variant::Std);
        decode_err(b"Zm$=", true, Base64Variant::Std);
        decode_err(b"Z===", true, Base64Variant::Std);
        decode_err(b"Zg", true, Base64Variant::Std);
        decode_err(b"Zm9v====", true, Base64Variant::Std);
        decode_err(b"Zm==A", true, Base64Variant::Std);
        decode_err(&[b'Z', b'g', 0, b'='], true, Base64Variant::Std);

        decode_ok(b"", b"", false, Base64Variant::Std);
        decode_ok(b"Zg", b"f", false, Base64Variant::Std);
        decode_ok(b"Zm8", b"fo", false, Base64Variant::Std);
        decode_ok(b"Zm9v", b"foo", false, Base64Variant::Std);
        decode_ok(b"Zm9vYg", b"foob", false, Base64Variant::Std);
        decode_ok(b"Zm9vYmE", b"fooba", false, Base64Variant::Std);
        decode_ok(b"Zm9vYmFy", b"foobar", false, Base64Variant::Std);
        decode_ok(b"TWFu", b"Man", false, Base64Variant::Std);
        decode_ok(
            b"SGVsbG8sIHdvcmxkIQ",
            b"Hello, world!",
            false,
            Base64Variant::Std,
        );
        decode_ok(
            b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            false,
            Base64Variant::Std,
        );
        decode_ok(
            b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo",
            b"abcdefghijklmnopqrstuvwxyz",
            false,
            Base64Variant::Std,
        );
        decode_ok(
            b"MDEyMzQ1Njc4OSsv",
            b"0123456789+/",
            false,
            Base64Variant::Std,
        );

        decode_err(b"Zg=!", false, Base64Variant::Std);
        decode_err(b"Zm$=", false, Base64Variant::Std);
        decode_err(b"Z===", false, Base64Variant::Std);
        decode_err(b"Zg=", false, Base64Variant::Std);
        decode_err(b"Zm9v====", false, Base64Variant::Std);
        decode_err(b"Zm==v", false, Base64Variant::Std);
        decode_err(&[b'Z', b'g', 0, b'='], false, Base64Variant::Std);
    }

    #[test]
    fn variants_match_linux_kunit() {
        let sample1 = [0x00, 0xfb, 0xff, 0x7f, 0x80];
        let mut std_buf = [0u8; 128];
        let mut url_buf = [0u8; 128];
        let mut imap_buf = [0u8; 128];
        let mut back = [0u8; 128];

        let n_std = base64_encode(&sample1, &mut std_buf, false, Base64Variant::Std).unwrap();
        let n_url = base64_encode(&sample1, &mut url_buf, false, Base64Variant::UrlSafe).unwrap();
        for b in &mut std_buf[..n_std] {
            if *b == b'+' {
                *b = b'-';
            } else if *b == b'/' {
                *b = b'_';
            }
        }
        assert_eq!(&std_buf[..n_std], &url_buf[..n_url]);
        let m = base64_decode(&url_buf[..n_url], &mut back, false, Base64Variant::UrlSafe).unwrap();
        assert_eq!(m, sample1.len());
        assert_eq!(&back[..m], &sample1);

        let n_std = base64_encode(&sample1, &mut std_buf, false, Base64Variant::Std).unwrap();
        let n_imap = base64_encode(&sample1, &mut imap_buf, false, Base64Variant::Imap).unwrap();
        for b in &mut std_buf[..n_std] {
            if *b == b'/' {
                *b = b',';
            }
        }
        assert_eq!(&std_buf[..n_std], &imap_buf[..n_imap]);
        let m = base64_decode(&imap_buf[..n_imap], &mut back, false, Base64Variant::Imap).unwrap();
        assert_eq!(m, sample1.len());
        assert_eq!(&back[..m], &sample1);

        decode_err(b"Zg==", false, Base64Variant::UrlSafe);
        decode_err(b"Zg==", false, Base64Variant::Imap);
    }

    #[test]
    fn short_buffers_are_einval() {
        let mut tiny = [0u8; 1];
        assert_eq!(
            base64_encode(b"foo", &mut tiny, true, Base64Variant::Std),
            Err(Errno::Inval)
        );
        assert_eq!(
            base64_decode(b"Zm9v", &mut tiny, true, Base64Variant::Std),
            Err(Errno::Inval)
        );
        assert_eq!(base64_chars(5), 8);
    }
}
