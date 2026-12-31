use ferrux_types::Errno;
use ferrux_ustar::{
    USTAR_BLOCK_SIZE, USTAR_MAGIC, USTAR_VERSION, UstarHeader, UstarIter, UstarTypeFlag,
    align_up_block, compute_checksums, decode_octal,
};

fn write_octal(dst: &mut [u8], mut val: u64) {
    let len = dst.len();
    if len == 0 {
        return;
    }
    if let Some(last) = dst.last_mut() {
        *last = 0;
    }
    let mut i = len.saturating_sub(1);
    while i > 0 {
        i = i.saturating_sub(1);
        let digit = (val % 8) as u8;
        val /= 8;
        if let Some(slot) = dst.get_mut(i) {
            *slot = b'0'.saturating_add(digit);
        }
    }
}

fn copy_field(dst: &mut [u8], val: &[u8]) {
    let n = val.len().min(dst.len());
    if let (Some(d), Some(s)) = (dst.get_mut(..n), val.get(..n)) {
        d.copy_from_slice(s);
    }
}

fn build_header(
    name: &[u8],
    prefix: &[u8],
    typeflag: u8,
    size: u64,
    mode: u64,
    signed_chksum: bool,
) -> [u8; USTAR_BLOCK_SIZE] {
    let mut hdr = [0u8; USTAR_BLOCK_SIZE];
    copy_field(&mut hdr[0..100], name);
    write_octal(&mut hdr[100..108], mode);
    write_octal(&mut hdr[108..116], 1000);
    write_octal(&mut hdr[116..124], 1000);
    write_octal(&mut hdr[124..136], size);
    write_octal(&mut hdr[136..148], 1_700_000_000);
    hdr[156] = typeflag;
    copy_field(&mut hdr[257..263], &USTAR_MAGIC);
    copy_field(&mut hdr[263..265], &USTAR_VERSION);
    copy_field(&mut hdr[265..297], b"root");
    copy_field(&mut hdr[297..329], b"wheel");
    copy_field(&mut hdr[345..500], prefix);

    let (usum, ssum) = compute_checksums(&hdr);
    let chksum_val = if signed_chksum {
        ssum.max(0) as u64
    } else {
        usum
    };
    write_octal(&mut hdr[148..156], chksum_val);
    hdr
}

#[test]
fn octal_and_block_alignment() {
    assert_eq!(decode_octal(b"0000644\0"), Ok(0o644));
    assert_eq!(decode_octal(b"   755 \0"), Ok(0o755));
    assert_eq!(decode_octal(b"\0\0\0\0\0\0\0\0"), Ok(0));
    assert_eq!(decode_octal(b"        "), Ok(0));
    assert_eq!(decode_octal(b"0008\0"), Err(Errno::Einval));
    assert_eq!(decode_octal(b"77777777777777777777777"), Err(Errno::Einval));

    assert_eq!(align_up_block(0), Ok(0));
    assert_eq!(align_up_block(1), Ok(512));
    assert_eq!(align_up_block(512), Ok(512));
    assert_eq!(align_up_block(513), Ok(1024));
    assert_eq!(align_up_block(u64::MAX), Err(Errno::Einval));
}

#[test]
fn header_parse_path_join_and_validation() {
    let raw = build_header(b"hello.txt", b"usr/share", b'0', 5, 0o644, false);
    let hdr = UstarHeader::parse(&raw).unwrap();
    assert_eq!(hdr.name, b"hello.txt");
    assert_eq!(hdr.prefix, b"usr/share");
    assert_eq!(hdr.mode, 0o644);
    assert_eq!(hdr.uid, 1000);
    assert_eq!(hdr.gid, 1000);
    assert_eq!(hdr.size, 5);
    assert_eq!(hdr.padded_size(), Ok(512));
    assert_eq!(hdr.typeflag, UstarTypeFlag::Regular);
    assert_eq!(hdr.uname, b"root");
    assert_eq!(hdr.gname, b"wheel");

    let mut path_buf = [0u8; 64];
    let n = hdr.join_path(&mut path_buf).unwrap();
    assert_eq!(path_buf.get(..n), Some(&b"usr/share/hello.txt"[..]));

    // Short output buffer rejected.
    let mut short = [0u8; 4];
    assert_eq!(hdr.join_path(&mut short), Err(Errno::Einval));

    // Bad magic rejected.
    let mut bad_magic = raw;
    bad_magic[257] = b'x';
    assert_eq!(UstarHeader::parse(&bad_magic), Err(Errno::Einval));

    // Bad version rejected.
    let mut bad_ver = raw;
    bad_ver[263] = b'1';
    assert_eq!(UstarHeader::parse(&bad_ver), Err(Errno::Einval));

    // Bad checksum rejected.
    let mut bad_sum = raw;
    bad_sum[0] ^= 0x01;
    assert_eq!(UstarHeader::parse(&bad_sum), Err(Errno::Einval));

    // Truncated header rejected.
    assert_eq!(UstarHeader::parse(&raw[..511]), Err(Errno::Einval));
}

#[test]
fn signed_checksum_accepted_for_high_bit_bytes() {
    let mut hdr = build_header(&[0xC3, 0xA9], b"", b'0', 0, 0o644, false);
    let (_usum, ssum) = compute_checksums(&hdr);
    assert!(ssum > 0);
    write_octal(&mut hdr[148..156], ssum as u64);
    let parsed = UstarHeader::parse(&hdr).unwrap();
    assert_eq!(parsed.name, &[0xC3, 0xA9]);
}

#[test]
fn zero_copy_iterator_and_truncation() {
    let mut archive = Vec::new();
    let dir_hdr = build_header(b"etc", b"", b'5', 0, 0o755, false);
    archive.extend_from_slice(&dir_hdr);

    let payload = b"hello";
    let file_hdr = build_header(b"msg", b"etc", b'0', payload.len() as u64, 0o644, false);
    archive.extend_from_slice(&file_hdr);
    let mut data_block = [0u8; USTAR_BLOCK_SIZE];
    if let Some(d) = data_block.get_mut(..payload.len()) {
        d.copy_from_slice(payload);
    }
    archive.extend_from_slice(&data_block);

    // Two zero EOF blocks.
    archive.extend_from_slice(&[0u8; USTAR_BLOCK_SIZE * 2]);

    let mut iter = UstarIter::new(&archive);
    let e1 = iter.next().unwrap().unwrap();
    assert_eq!(e1.header.typeflag, UstarTypeFlag::Directory);
    assert_eq!(e1.data, b"");

    let e2 = iter.next().unwrap().unwrap();
    assert_eq!(e2.header.typeflag, UstarTypeFlag::Regular);
    assert_eq!(e2.data, b"hello");

    assert!(iter.next().is_none());

    // Truncated payload yields Err(Einval) and stops.
    let truncated = archive.get(..USTAR_BLOCK_SIZE * 2 + 10).unwrap();
    let mut bad_iter = UstarIter::new(truncated);
    assert!(bad_iter.next().unwrap().is_ok());
    assert_eq!(bad_iter.next(), Some(Err(Errno::Einval)));
    assert!(bad_iter.next().is_none());
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let r1 = build_header(b"a", b"", b'0', 10, 0o644, false);
    let r2 = build_header(b"b", b"", b'0', 10, 0o644, false);
    let h1 = UstarHeader::parse(&r1).unwrap();
    let h1_dup = UstarHeader::parse(&r1).unwrap();
    let h2 = UstarHeader::parse(&r2).unwrap();
    assert_eq!(h1.hash_state(), h1_dup.hash_state());
    assert_ne!(h1.hash_state(), h2.hash_state());
}