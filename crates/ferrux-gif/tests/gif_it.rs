use ferrux_gif::{
    GIF_IMAGE_DESCRIPTOR_SIZE, GIF_IMAGE_SEPARATOR, GIF_LSD_SIZE, GifVersion, ImageDescriptor,
    LogicalScreenDescriptor, color_table_bytes, color_table_entries,
};
use ferrux_types::Errno;

#[test]
fn version_header_roundtrip_and_rejection() {
    assert_eq!(GifVersion::decode(&GifVersion::V87a.encode()), Ok(GifVersion::V87a));
    assert_eq!(GifVersion::decode(&GifVersion::V89a.encode()), Ok(GifVersion::V89a));
    assert_eq!(GifVersion::decode(b"GIF90a"), Err(Errno::Einval));
    assert_eq!(GifVersion::decode(b"GIF89"), Err(Errno::Einval));
}

#[test]
fn color_table_size_math() {
    assert_eq!(color_table_entries(0), Ok(2));
    assert_eq!(color_table_bytes(0), Ok(6));
    assert_eq!(color_table_entries(7), Ok(256));
    assert_eq!(color_table_bytes(7), Ok(768));
    assert_eq!(color_table_entries(8), Err(Errno::Einval));
    assert_eq!(color_table_bytes(8), Err(Errno::Einval));
}

#[test]
fn logical_screen_descriptor_roundtrip_and_validation() {
    let lsd = LogicalScreenDescriptor {
        width: 320,
        height: 240,
        global_color_table_flag: true,
        color_resolution: 7,
        sort_flag: false,
        global_color_table_size: 7,
        background_color_index: 1,
        pixel_aspect_ratio: 0,
    };
    assert_eq!(lsd.global_color_table_entries(), 256);
    assert_eq!(lsd.global_color_table_byte_len(), 768);

    let enc_res = lsd.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), GIF_LSD_SIZE);
    assert_eq!(LogicalScreenDescriptor::decode(&enc), Ok(lsd));

    // Zero dimensions rejected
    let mut bad_w = lsd;
    bad_w.width = 0;
    assert_eq!(bad_w.encode(), Err(Errno::Einval));

    let mut bad_h = lsd;
    bad_h.height = 0;
    assert_eq!(bad_h.validate(), Err(Errno::Einval));

    // Disabled global color table reports 0 bytes
    let mut no_gct = lsd;
    no_gct.global_color_table_flag = false;
    assert_eq!(no_gct.global_color_table_byte_len(), 0);
}

#[test]
fn image_descriptor_roundtrip_and_rejection() {
    let img = ImageDescriptor {
        left: 10,
        top: 20,
        width: 100,
        height: 50,
        local_color_table_flag: true,
        interlace_flag: true,
        sort_flag: false,
        local_color_table_size: 3, // 16 entries, 48 bytes
    };
    assert_eq!(img.local_color_table_byte_len(), 48);

    let enc_res = img.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), GIF_IMAGE_DESCRIPTOR_SIZE);
    assert_eq!(enc.first().copied(), Some(GIF_IMAGE_SEPARATOR));
    assert_eq!(ImageDescriptor::decode(&enc), Ok(img));

    // Bad separator rejected
    let mut bad_sep = enc;
    if let Some(s) = bad_sep.get_mut(0) {
        *s = 0x21;
    }
    assert_eq!(ImageDescriptor::decode(&bad_sep), Err(Errno::Einval));

    // Zero width/height rejected
    let mut bad_dim = img;
    bad_dim.width = 0;
    assert_eq!(bad_dim.validate(), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    assert_eq!(GifVersion::V89a.hash_state(), GifVersion::V89a.hash_state());
    assert_ne!(GifVersion::V87a.hash_state(), GifVersion::V89a.hash_state());

    let lsd = LogicalScreenDescriptor {
        width: 64,
        height: 64,
        global_color_table_flag: false,
        color_resolution: 7,
        sort_flag: false,
        global_color_table_size: 0,
        background_color_index: 0,
        pixel_aspect_ratio: 0,
    };
    assert_eq!(lsd.hash_state(), lsd.hash_state());
    let mut lsd2 = lsd;
    lsd2.width = 65;
    assert_ne!(lsd.hash_state(), lsd2.hash_state());

    let img = ImageDescriptor {
        left: 0,
        top: 0,
        width: 64,
        height: 64,
        local_color_table_flag: false,
        interlace_flag: false,
        sort_flag: false,
        local_color_table_size: 0,
    };
    assert_eq!(img.hash_state(), img.hash_state());
    let mut img2 = img;
    img2.interlace_flag = true;
    assert_ne!(img.hash_state(), img2.hash_state());
}
