use ferrux_types::Errno;
use ferrux_webp::{
    VP8X_FOURCC, VP8X_MAX_DIM_MINUS_1, VP8X_PAYLOAD_SIZE, WEBP_RIFF_HEADER_SIZE, Vp8xHeader,
    WebpChunkIter, WebpRiffHeader,
};

#[test]
fn riff_header_roundtrip_and_rejection() {
    let hdr = WebpRiffHeader {
        file_size_minus_8: 32,
    };
    let enc_res = hdr.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), WEBP_RIFF_HEADER_SIZE);
    assert_eq!(WebpRiffHeader::decode(&enc), Ok(hdr));

    // Size < 4 rejected
    assert_eq!(
        (WebpRiffHeader {
            file_size_minus_8: 3
        })
        .encode(),
        Err(Errno::Einval)
    );

    // Bad RIFF signature
    let mut bad_riff = enc;
    if let Some(s) = bad_riff.get_mut(0) {
        *s = b'X';
    }
    assert_eq!(WebpRiffHeader::decode(&bad_riff), Err(Errno::Einval));

    // Bad WEBP signature
    let mut bad_webp = enc;
    if let Some(s) = bad_webp.get_mut(8) {
        *s = b'A';
    }
    assert_eq!(WebpRiffHeader::decode(&bad_webp), Err(Errno::Einval));
}

#[test]
fn vp8x_roundtrip_reserved_and_dimension_checks() {
    let vp8x = Vp8xHeader {
        icc: true,
        alpha: true,
        exif: false,
        xmp: true,
        animation: false,
        canvas_width_minus_1: 1919,
        canvas_height_minus_1: 1079,
    };
    assert_eq!(vp8x.width(), Ok(1920));
    assert_eq!(vp8x.height(), Ok(1080));
    assert_eq!(vp8x.pixel_count(), Ok(1920 * 1080));

    let enc_res = vp8x.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), VP8X_PAYLOAD_SIZE);
    assert_eq!(Vp8xHeader::decode(&enc), Ok(vp8x));

    // Non-zero reserved byte rejected
    let mut bad_res = enc;
    if let Some(b) = bad_res.get_mut(2) {
        *b = 0x01;
    }
    assert_eq!(Vp8xHeader::decode(&bad_res), Err(Errno::Einval));

    // Overflowing width * height > u32::MAX rejected
    let overflow = Vp8xHeader {
        icc: false,
        alpha: false,
        exif: false,
        xmp: false,
        animation: false,
        canvas_width_minus_1: 0x0001_0000,
        canvas_height_minus_1: 0x0001_0000,
    };
    assert_eq!(overflow.pixel_count(), Err(Errno::Einval));
    assert_eq!(overflow.encode(), Err(Errno::Einval));

    // Over 24-bit dimension rejected
    let too_wide = Vp8xHeader {
        canvas_width_minus_1: VP8X_MAX_DIM_MINUS_1.saturating_add(1),
        ..vp8x
    };
    assert_eq!(too_wide.width(), Err(Errno::Einval));
}

#[test]
fn chunk_iterator_handles_even_padding_and_truncation() {
    let vp8x = Vp8xHeader {
        icc: false,
        alpha: true,
        exif: false,
        xmp: false,
        animation: false,
        canvas_width_minus_1: 15,
        canvas_height_minus_1: 15,
    };
    let Ok(vp8x_bytes) = vp8x.encode() else {
        return;
    };
    let Ok(riff_bytes) = (WebpRiffHeader {
        file_size_minus_8: 34,
    })
    .encode() else {
        return;
    };

    // Layout: RIFF(12) + VP8X(8+10) + VP8 (8+3+1pad) = 42 bytes
    let mut image = [0u8; 42];
    if let Some(dst) = image.get_mut(0..12) {
        dst.copy_from_slice(&riff_bytes);
    }
    if let Some(dst) = image.get_mut(12..16) {
        dst.copy_from_slice(&VP8X_FOURCC);
    }
    if let Some(dst) = image.get_mut(16..20) {
        dst.copy_from_slice(&10u32.to_le_bytes());
    }
    if let Some(dst) = image.get_mut(20..30) {
        dst.copy_from_slice(&vp8x_bytes);
    }
    if let Some(dst) = image.get_mut(30..34) {
        dst.copy_from_slice(b"VP8 ");
    }
    if let Some(dst) = image.get_mut(34..38) {
        dst.copy_from_slice(&3u32.to_le_bytes());
    }
    if let Some(dst) = image.get_mut(38..41) {
        dst.copy_from_slice(&[0x11, 0x22, 0x33]);
    }
    // byte 41 is 0x00 odd-size padding

    let iter_res = WebpChunkIter::from_webp(&image);
    assert!(iter_res.is_ok());
    let Ok(mut iter) = iter_res else {
        return;
    };
    assert_eq!(iter.next(), Some(Ok((VP8X_FOURCC, vp8x_bytes.as_slice()))));
    assert_eq!(
        iter.next(),
        Some(Ok((*b"VP8 ", [0x11, 0x22, 0x33].as_slice())))
    );
    assert_eq!(iter.next(), None);

    // Missing padding byte rejected
    if let Some(no_pad) = image.get(0..41)
        && let Ok(mut bad_iter) = WebpChunkIter::from_webp(no_pad)
    {
        assert!(bad_iter.next().is_some());
        assert_eq!(bad_iter.next(), Some(Err(Errno::Einval)));
    }
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let r = WebpRiffHeader {
        file_size_minus_8: 100,
    };
    assert_eq!(r.hash_state(), r.hash_state());
    let r2 = WebpRiffHeader {
        file_size_minus_8: 101,
    };
    assert_ne!(r.hash_state(), r2.hash_state());

    let v = Vp8xHeader {
        icc: false,
        alpha: false,
        exif: false,
        xmp: false,
        animation: false,
        canvas_width_minus_1: 10,
        canvas_height_minus_1: 20,
    };
    assert_eq!(v.hash_state(), v.hash_state());
    let mut v2 = v;
    v2.animation = true;
    assert_ne!(v.hash_state(), v2.hash_state());
}
