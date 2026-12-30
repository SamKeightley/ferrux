use ferrux_romfs::{
    ROMFS_FLAG_EXEC, RomfsFileHeader, RomfsFileType, RomfsSuperblock, align16,
};
use ferrux_types::Errno;

#[test]
fn align16_and_overflow_safety() {
    assert_eq!(align16(0), Ok(0));
    assert_eq!(align16(1), Ok(16));
    assert_eq!(align16(16), Ok(16));
    assert_eq!(align16(17), Ok(32));
    assert_eq!(align16(usize::MAX), Err(Errno::Einval));
}

#[test]
fn superblock_roundtrip_and_tamper_rejection() {
    let mut img = [0u8; 64];
    let hdr_len = RomfsSuperblock::encode(64, b"ferrux-vol", &mut img);
    assert_eq!(hdr_len, Ok(32));

    let sb = RomfsSuperblock::parse(&img);
    assert!(sb.is_ok());
    let sb = sb.unwrap_or(RomfsSuperblock {
        full_size: 0,
        checksum: 0,
        volume_name: &[],
        header_len: 0,
    });
    assert_eq!(sb.full_size, 64);
    assert_eq!(sb.volume_name, b"ferrux-vol");
    assert_eq!(sb.header_len, 32);

    // Bad magic rejected.
    let mut bad_magic = img;
    if let Some(b) = bad_magic.get_mut(0) {
        *b = b'X';
    }
    assert_eq!(RomfsSuperblock::parse(&bad_magic), Err(Errno::Einval));

    // Tampered checksum/data rejected.
    let mut bad_csum = img;
    if let Some(b) = bad_csum.get_mut(20) {
        *b ^= 0x01;
    }
    assert_eq!(RomfsSuperblock::parse(&bad_csum), Err(Errno::Einval));

    // Undersized buffer rejected.
    assert_eq!(RomfsSuperblock::parse(&[0u8; 8]), Err(Errno::Einval));
}

#[test]
fn file_header_parsing_and_hash_state() {
    let mut buf = [0u8; 32];
    let next = 0x40u32 | ROMFS_FLAG_EXEC | (RomfsFileType::Regular as u32);
    if let Some(s) = buf.get_mut(0..4) {
        s.copy_from_slice(&next.to_be_bytes());
    }
    if let Some(s) = buf.get_mut(4..8) {
        s.copy_from_slice(&0x1234u32.to_be_bytes());
    }
    if let Some(s) = buf.get_mut(8..12) {
        s.copy_from_slice(&512u32.to_be_bytes());
    }
    if let Some(s) = buf.get_mut(16..20) {
        s.copy_from_slice(b"init");
    }

    let fh = RomfsFileHeader::parse(&buf);
    assert!(fh.is_ok());
    let fh = fh.unwrap_or(RomfsFileHeader {
        next_filehdr: 0,
        spec_info: 0,
        size: 0,
        checksum: 0,
        filename: &[],
        header_len: 0,
    });
    assert_eq!(fh.next_offset(), 0x40);
    assert!(fh.is_executable());
    assert_eq!(fh.file_type(), RomfsFileType::Regular);
    assert_eq!(fh.spec_info, 0x1234);
    assert_eq!(fh.size, 512);
    assert_eq!(fh.filename, b"init");
    assert_eq!(fh.header_len, 32);

    // Hash determinism.
    let fh2 = RomfsFileHeader::parse(&buf);
    assert_eq!(fh2.map(|h| h.state_hash()), Ok(fh.state_hash()));

    // Missing NUL terminator rejected.
    let mut no_nul = buf;
    if let Some(s) = no_nul.get_mut(16..32) {
        s.fill(b'a');
    }
    assert_eq!(RomfsFileHeader::parse(&no_nul), Err(Errno::Einval));
}
