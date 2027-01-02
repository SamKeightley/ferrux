// SPDX-License-Identifier: GPL-2.0-only
//! Integration tests for `ferrux-fb`.

use ferrux_media_input::fb::{
    FbInfo, PixelFormat, Rgb, clear, fill_rect, get_pixel, hash_state, put_pixel,
};
use ferrux_types::Errno;

#[test]
fn format_encode_decode_roundtrip() {
    let color = Rgb::new(0x12, 0x34, 0x56);

    for fmt in [
        PixelFormat::Xrgb8888,
        PixelFormat::Rgb888,
        PixelFormat::Bgrx8888,
    ] {
        let encoded = fmt.encode(color);
        let decoded = fmt
            .decode(encoded.get(..fmt.bytes_per_pixel()).unwrap())
            .unwrap();
        assert_eq!(decoded, color);
    }

    // Rgb565 preserves top 5/6/5 bits cleanly and maps white/black exactly.
    let black = Rgb::new(0, 0, 0);
    let white = Rgb::new(255, 255, 255);
    assert_eq!(
        PixelFormat::Rgb565
            .decode(PixelFormat::Rgb565.encode(black).get(..2).unwrap())
            .unwrap(),
        black
    );
    assert_eq!(
        PixelFormat::Rgb565
            .decode(PixelFormat::Rgb565.encode(white).get(..2).unwrap())
            .unwrap(),
        white
    );
    assert_eq!(PixelFormat::Rgb565.decode(&[0xFF]), Err(Errno::Einval));
}

#[test]
fn stride_validation_and_overflow_rejection() {
    // Zero width or height -> EINVAL.
    assert_eq!(
        FbInfo::new(0, 10, 40, PixelFormat::Xrgb8888),
        Err(Errno::Einval)
    );
    assert_eq!(
        FbInfo::new(10, 0, 40, PixelFormat::Xrgb8888),
        Err(Errno::Einval)
    );

    // Stride smaller than width * bpp -> EINVAL.
    assert_eq!(
        FbInfo::new(10, 10, 39, PixelFormat::Xrgb8888),
        Err(Errno::Einval)
    );
    assert_eq!(
        FbInfo::new(10, 10, 29, PixelFormat::Rgb888),
        Err(Errno::Einval)
    );

    // Total size overflow -> EOVERFLOW.
    assert_eq!(
        FbInfo::new(1, u32::MAX, usize::MAX / 2, PixelFormat::Xrgb8888),
        Err(Errno::Eoverflow)
    );

    // Undersized backing buffer rejected with EINVAL.
    let info = FbInfo::new(4, 4, 20, PixelFormat::Xrgb8888).unwrap();
    assert_eq!(info.total_bytes(), Ok(80));
    let mut short = [0u8; 79];
    assert_eq!(
        put_pixel(&info, &mut short, 0, 0, Rgb::new(1, 2, 3)),
        Err(Errno::Einval)
    );
    assert_eq!(get_pixel(&info, &short, 0, 0), Err(Errno::Einval));
    assert_eq!(
        clear(&info, &mut short, Rgb::new(0, 0, 0)),
        Err(Errno::Einval)
    );
    assert_eq!(hash_state(&info, &short), Err(Errno::Einval));
}

#[test]
fn put_get_clipped_fill_rect_and_hash_state() {
    // 4x3 framebuffer with extra 4 bytes of stride padding per row (20 bytes/row).
    let info = FbInfo::new(4, 3, 20, PixelFormat::Xrgb8888).unwrap();
    let mut buf1 = [0u8; 60];
    let mut buf2 = [0xAAu8; 60]; // Distinct stride padding bytes.

    clear(&info, &mut buf1, Rgb::new(0, 0, 0)).unwrap();
    clear(&info, &mut buf2, Rgb::new(0, 0, 0)).unwrap();

    // hash_state ignores padding bytes outside visible width * bpp.
    assert_eq!(hash_state(&info, &buf1), hash_state(&info, &buf2));

    // Out-of-bounds put/get -> EINVAL.
    assert_eq!(
        put_pixel(&info, &mut buf1, 4, 0, Rgb::new(255, 0, 0)),
        Err(Errno::Einval)
    );
    assert_eq!(get_pixel(&info, &buf1, 0, 3), Err(Errno::Einval));

    // Clipped fill_rect starting at (2, 1) with size (10, 10) clips to 2x2 = 4 pixels.
    let red = Rgb::new(0xFF, 0x00, 0x00);
    let written = fill_rect(&info, &mut buf1, 2, 1, 10, 10, red).unwrap();
    assert_eq!(written, 4);
    assert_eq!(get_pixel(&info, &buf1, 2, 1), Ok(red));
    assert_eq!(get_pixel(&info, &buf1, 3, 2), Ok(red));
    assert_eq!(get_pixel(&info, &buf1, 1, 1), Ok(Rgb::new(0, 0, 0)));

    // Completely off-screen fill_rect writes 0 pixels.
    assert_eq!(fill_rect(&info, &mut buf1, 99, 99, 4, 4, red), Ok(0));

    // Drawing mutates hash_state.
    assert_ne!(hash_state(&info, &buf1), hash_state(&info, &buf2));
}
