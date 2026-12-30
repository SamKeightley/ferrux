use ferrux_cpio::{
    CPIO_NEWC_HDR_LEN, CpioMagic, CpioNewcHeader, align4, is_trailer,
};
use ferrux_types::Errno;

fn sample_header(magic: CpioMagic) -> CpioNewcHeader {
    CpioNewcHeader {
        magic,
        ino: 0x0000_0042,
        mode: 0o100644,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0x6772_0000,
        filesize: 1234,
        devmajor: 1,
        devminor: 2,
        rdevmajor: 0,
        rdevminor: 0,
        namesize: 5,
        check: if matches!(magic, CpioMagic::Crc) {
            0xdead_beef
        } else {
            0
        },
    }
}

#[test]
fn newc_and_crc_roundtrips() {
    for magic in [CpioMagic::Newc, CpioMagic::Crc] {
        let hdr = sample_header(magic);
        let encoded = hdr.encode();
        assert_eq!(encoded.len(), CPIO_NEWC_HDR_LEN);
        assert_eq!(&encoded[..6], magic.as_bytes());
        assert_eq!(CpioNewcHeader::decode(&encoded), Ok(hdr));
    }
}

#[test]
fn invalid_magic_hex_namesize_and_truncation_rejected() {
    let hdr = sample_header(CpioMagic::Newc);
    let encoded = hdr.encode();

    // Truncated and oversized buffers.
    assert_eq!(CpioNewcHeader::decode(&encoded[..109]), Err(Errno::Einval));
    assert_eq!(CpioNewcHeader::decode(&[b'0'; 111]), Err(Errno::Einval));

    // Invalid magic.
    let mut bad_magic = encoded;
    bad_magic[5] = b'3';
    assert_eq!(CpioNewcHeader::decode(&bad_magic), Err(Errno::Einval));

    // Invalid hex character.
    let mut bad_hex = encoded;
    bad_hex[10] = b'G';
    assert_eq!(CpioNewcHeader::decode(&bad_hex), Err(Errno::Einval));

    // Zero namesize rejected.
    let mut zero_name = hdr;
    zero_name.namesize = 0;
    assert_eq!(CpioNewcHeader::decode(&zero_name.encode()), Err(Errno::Einval));
}

#[test]
fn align4_and_trailer_helpers() {
    assert_eq!(align4(0), Ok(0));
    assert_eq!(align4(1), Ok(4));
    assert_eq!(align4(4), Ok(4));
    assert_eq!(align4(5), Ok(8));
    assert_eq!(align4(110 + 11), Ok(124));
    assert_eq!(align4(usize::MAX), Err(Errno::Einval));

    assert!(is_trailer("TRAILER!!!"));
    assert!(!is_trailer("trailer!!!"));
    assert!(!is_trailer("init"));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let h1 = sample_header(CpioMagic::Newc);
    let h2 = sample_header(CpioMagic::Crc);
    let mut h3 = h1;
    h3.filesize = 1235;

    assert_eq!(h1.hash_state(), h1.hash_state());
    assert_ne!(h1.hash_state(), h2.hash_state());
    assert_ne!(h1.hash_state(), h3.hash_state());
}
