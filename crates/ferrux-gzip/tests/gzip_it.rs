use ferrux_gzip::{
    FCOMMENT, FEXTRA, FHCRC, FNAME, FTEXT, GZIP_CM_DEFLATE, GZIP_ID1, GZIP_ID2, GZIP_TRAILER_LEN,
    GzipHeader, GzipTrailer,
};
use ferrux_types::Errno;

#[test]
fn minimal_header_parse() {
    let raw = [
        GZIP_ID1,
        GZIP_ID2,
        GZIP_CM_DEFLATE,
        FTEXT,
        0x78,
        0x56,
        0x34,
        0x12,
        0x02,
        0x03,
        0xFF, // trailing payload byte not consumed
    ];
    let parsed = GzipHeader::parse(&raw);
    assert_eq!(
        parsed,
        Ok((
            GzipHeader {
                flags: FTEXT,
                mtime: 0x1234_5678,
                xfl: 0x02,
                os: 0x03,
                extra: None,
                fname: None,
                fcomment: None,
                hcrc: None,
            },
            10,
        ))
    );
}

#[test]
fn optional_fields_header_parse() {
    let flags = FEXTRA | FNAME | FCOMMENT | FHCRC;
    let raw = [
        GZIP_ID1,
        GZIP_ID2,
        GZIP_CM_DEFLATE,
        flags,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x03,
        // FEXTRA (len = 3)
        0x03,
        0x00,
        b'A',
        b'B',
        b'C',
        // FNAME
        b'f',
        b'o',
        b'o',
        b'.',
        b't',
        b'x',
        b't',
        0x00,
        // FCOMMENT
        b'o',
        b'k',
        0x00,
        // FHCRC (LE)
        0xCD,
        0xAB,
    ];
    let parsed = GzipHeader::parse(&raw);
    assert_eq!(
        parsed,
        Ok((
            GzipHeader {
                flags,
                mtime: 1,
                xfl: 0,
                os: 3,
                extra: Some(b"ABC"),
                fname: Some(b"foo.txt"),
                fcomment: Some(b"ok"),
                hcrc: Some(0xABCD),
            },
            raw.len(),
        ))
    );
}

#[test]
fn rejects_bad_magic_method_and_truncation() {
    // Bad ID1/ID2
    assert_eq!(
        GzipHeader::parse(&[0x00, GZIP_ID2, GZIP_CM_DEFLATE, 0, 0, 0, 0, 0, 0, 0]),
        Err(Errno::Einval)
    );
    assert_eq!(
        GzipHeader::parse(&[GZIP_ID1, 0x00, GZIP_CM_DEFLATE, 0, 0, 0, 0, 0, 0, 0]),
        Err(Errno::Einval)
    );
    // Unsupported CM
    assert_eq!(
        GzipHeader::parse(&[GZIP_ID1, GZIP_ID2, 9, 0, 0, 0, 0, 0, 0, 0]),
        Err(Errno::Einval)
    );
    // Short base header
    assert_eq!(GzipHeader::parse(&[GZIP_ID1, GZIP_ID2]), Err(Errno::Einval));
    // Truncated FEXTRA
    assert_eq!(
        GzipHeader::parse(&[GZIP_ID1, GZIP_ID2, GZIP_CM_DEFLATE, FEXTRA, 0, 0, 0, 0, 0, 0, 5, 0, 1]),
        Err(Errno::Einval)
    );
    // Unterminated FNAME
    assert_eq!(
        GzipHeader::parse(&[GZIP_ID1, GZIP_ID2, GZIP_CM_DEFLATE, FNAME, 0, 0, 0, 0, 0, 0, b'a', b'b']),
        Err(Errno::Einval)
    );
    // Truncated FHCRC
    assert_eq!(
        GzipHeader::parse(&[GZIP_ID1, GZIP_ID2, GZIP_CM_DEFLATE, FHCRC, 0, 0, 0, 0, 0, 0, 0x11]),
        Err(Errno::Einval)
    );
}

#[test]
fn trailer_roundtrip_and_hash_state() {
    let trailer = GzipTrailer {
        crc32: 0xDEAD_BEEF,
        isize: 1024,
    };
    let mut buf = [0u8; GZIP_TRAILER_LEN];
    assert_eq!(trailer.encode(&mut buf), Ok(()));
    assert_eq!(GzipTrailer::decode(&buf), Ok(trailer));
    let short_trailer = [0u8; GZIP_TRAILER_LEN - 1];
    assert_eq!(GzipTrailer::decode(&short_trailer), Err(Errno::Einval));

    let h1 = trailer.hash_state();
    let h2 = trailer.hash_state();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
    let mut modified_t = trailer;
    modified_t.isize = 1025;
    assert_ne!(h1, modified_t.hash_state());

    let hdr = GzipHeader {
        flags: FNAME,
        mtime: 42,
        xfl: 0,
        os: 3,
        extra: None,
        fname: Some(b"a"),
        fcomment: None,
        hcrc: None,
    };
    let hh = hdr.hash_state();
    assert_eq!(hh, hdr.hash_state());
    assert_ne!(hh, 0);
    let mut hdr2 = hdr;
    hdr2.fname = Some(b"b");
    assert_ne!(hh, hdr2.hash_state());
}
