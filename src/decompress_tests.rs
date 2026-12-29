use super::*;

const GZIP: &[u8] =
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x0a\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x19\x6a\xd2\xdf\x0a\x00\x00\x00";
const BZIP2: &[u8] = b"\x42\x5a\x68\x31\x31\x41\x59\x26\x53\x59\xc7\x0a\xcc\x90\x00\x00\x02\x19\x80\x40\x00\x10\x00\x12\x65\xc2\x10\x20\x00\x31\x03\x40\xd0\x20\x01\xa6\x9a\x1e\xe4\xe0\x2d\xdc\x7c\x5d\xc9\x14\xe1\x42\x43\x1c\x2b\x32\x40";
const LZMA: &[u8] = b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x34\x19\x49\xee\x8d\xe9\x16\xfd\x57\x57\x31\x29\x26\xa6\x23\x2d\xff\xfc\x5a\xa0\x00";
const XZ: &[u8] = b"\xfd7zXZ\x00\x00\x01\x69\x22\xde\x36\x02\x00\x21\x01\x16\x00\x00\x00\x74\x2f\xe5\xa3\xe0\x00\x45\x00\x28\x5d\x00\x25\x1b\xc9\x27\x0d\x04\xf1\x69\xbb\xb9\xaf\x24\xaf\x9b\x97\x08\x28\x68\x5f\xf8\x04\x84\x79\x15\xea\xed\xeb\x0e\x94\xb0\xc8\x10\xcd\x06\x3d\xc4\x48\xf8\x00\x00\x00\xd2\x46\x44\x93\x00\x01\x40\x46\x8b\x1e\x40\x4f\x90\x42\x99\x0d\x01\x00\x00\x00\x00\x01\x59\x5a";
const ZSTD: &[u8] = b"\x28\xb5\x2f\xfd\x04\x50\xf5\x00\x00\xb8\x54\x68\x65\x20\x61\x6c\x67\x6f\x72\x69\x74\x68\x6d\x20\x69\x73\x20\x7a\x73\x74\x64\x2e\x20\x01\x00\x55\x73\x36\x01\x6b\xf4\x13\x35";
const LZO: &[u8] = b"\x89\x4c\x5a\x4f\x00\x0d\x0a\x1a\x0a\x09\x40\x20\x50\x09\x40\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x23\x00\x00\x00\x23\x00\x00\x00\x00\x68\x65\x6c\x6c\x6f\x20\x6c\x7a\x6f\x20\x70\x61\x79\x6c\x6f\x61\x64\x20\x68\x65\x6c\x6c\x6f\x20\x6c\x7a\x6f\x20\x70\x61\x79\x6c\x6f\x61\x64\x00\x00\x00\x00";

fn workspace<'a>(
    bzip2: &'a mut [u32],
    lzma: &'a mut [u16],
    xz: &'a mut [u8],
) -> DecompressWorkspace<'a> {
    DecompressWorkspace { bzip2, lzma, xz }
}

#[test]
fn decompress_method_matches_linux_magic_table() {
    assert_eq!(decompress_method(b"").name, None);
    assert_eq!(decompress_method(b"\x1f").name, None);
    assert_eq!(decompress_method(b"xx").name, None);
    assert_eq!(decompress_method(b"\x1f\x8b").name, Some("gzip"));
    assert_eq!(decompress_method(b"\x1f\x9e").name, Some("gzip"));
    assert_eq!(decompress_method(b"\x42\x5a").name, Some("bzip2"));
    assert_eq!(decompress_method(b"\x5d\x00").name, Some("lzma"));
    assert_eq!(decompress_method(b"\xfd\x37").name, Some("xz"));
    assert_eq!(decompress_method(b"\x89\x4c").name, Some("lzo"));
    assert_eq!(decompress_method(b"\x02\x21").name, Some("lz4"));
    assert_eq!(decompress_method(b"\x28\xb5").name, Some("zstd"));
}

#[test]
fn decompress_uses_ported_decoders() {
    let mut bzip2 = [0u32; 100_000];
    let mut lzma = [0u16; 8192];
    let mut xz = [0u8; 1];
    let mut out = [0u8; 256];

    let n = decompress(
        GZIP,
        &mut out,
        &mut workspace(&mut bzip2, &mut lzma, &mut xz),
    );
    assert_eq!(n, Ok(10));
    assert_eq!(&out[..10], b"hello gzip");

    let n = decompress(
        BZIP2,
        &mut out,
        &mut workspace(&mut bzip2, &mut lzma, &mut xz),
    );
    assert_eq!(n, Ok(13));
    assert_eq!(&out[..13], b"hello bunzip2");

    let n = decompress(
        LZMA,
        &mut out,
        &mut workspace(&mut bzip2, &mut lzma, &mut xz),
    );
    assert_eq!(n, Ok(12));
    assert_eq!(&out[..12], b"hello unlzma");

    let n = decompress(XZ, &mut out, &mut workspace(&mut bzip2, &mut lzma, &mut xz));
    assert_eq!(n, Ok(70));
    assert_eq!(
        &out[..70],
        b"Join us now and share the software Join us now and share the software "
    );

    let n = decompress(
        ZSTD,
        &mut out,
        &mut workspace(&mut bzip2, &mut lzma, &mut xz),
    );
    assert_eq!(n, Ok(68));
    assert_eq!(
        &out[..68],
        b"The algorithm is zstd. The algorithm is zstd. The algorithm is zstd."
    );

    let n = decompress(
        LZO,
        &mut out,
        &mut workspace(&mut bzip2, &mut lzma, &mut xz),
    );
    assert_eq!(n, Ok(35));
    assert_eq!(&out[..35], b"hello lzo payload hello lzo payload");

    let plain = b"hello unlz4";
    let mut packed = [0u8; 64];
    let packed_len = crate::lz4::lz4_compress_default(
        plain,
        &mut packed[..crate::lz4::lz4_compress_bound(plain.len())],
    );
    assert!(packed_len > 0);
    let mut lz4 = [0u8; 80];
    lz4[..4].copy_from_slice(&0x184C_2102u32.to_le_bytes());
    lz4[4..8].copy_from_slice(&(packed_len as u32).to_le_bytes());
    lz4[8..8 + packed_len].copy_from_slice(&packed[..packed_len]);
    let n = decompress(
        &lz4[..8 + packed_len],
        &mut out,
        &mut workspace(&mut bzip2, &mut lzma, &mut xz),
    );
    assert_eq!(n, Ok(plain.len()));
    assert_eq!(&out[..plain.len()], plain);
    assert_eq!(
        decompress(
            b"plain",
            &mut out,
            &mut workspace(&mut bzip2, &mut lzma, &mut xz)
        ),
        Err(-1)
    );
}
