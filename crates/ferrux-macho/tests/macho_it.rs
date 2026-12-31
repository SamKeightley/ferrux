use ferrux_macho::{
    LOAD_COMMAND_HEADER_SIZE, LoadCommandHeader, LoadCommandIter, MACH_HEADER_64_SIZE, MH_MAGIC_64,
    MachHeader64,
};
use ferrux_types::Errno;

fn sample_header(ncmds: u32, sizeofcmds: u32) -> MachHeader64 {
    MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: 0x0100_0007, // x86_64
        cpusubtype: 3,
        filetype: 2, // MH_EXECUTE
        ncmds,
        sizeofcmds,
        flags: 0x0020_0085,
        reserved: 0,
    }
}

#[test]
fn mach_header_roundtrip_and_validation() {
    let hdr = sample_header(2, 24);
    assert_eq!(hdr.total_commands_end(), Ok(MACH_HEADER_64_SIZE + 24));

    let enc_res = hdr.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), MACH_HEADER_64_SIZE);
    assert_eq!(MachHeader64::decode(&enc), Ok(hdr));

    // Short buffer rejected
    if let Some(short) = enc.get(0..MACH_HEADER_64_SIZE.saturating_sub(1)) {
        assert_eq!(MachHeader64::decode(short), Err(Errno::Einval));
    }

    // Bad magic rejected
    let mut bad_magic = hdr;
    bad_magic.magic = 0xFEED_FACE;
    assert_eq!(bad_magic.encode(), Err(Errno::Einval));

    // Non-zero reserved rejected
    let mut bad_res = hdr;
    bad_res.reserved = 1;
    assert_eq!(bad_res.validate(), Err(Errno::Einval));
}

#[test]
fn load_command_header_roundtrip_and_alignment() {
    let lc = LoadCommandHeader {
        cmd: 0x19, // LC_SEGMENT_64
        cmdsize: 16,
    };
    let enc_res = lc.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), LOAD_COMMAND_HEADER_SIZE);
    assert_eq!(LoadCommandHeader::decode(&enc), Ok(lc));

    // Too small (< 8)
    let small = LoadCommandHeader { cmd: 1, cmdsize: 4 };
    assert_eq!(small.validate(), Err(Errno::Einval));

    // Misaligned (not multiple of 4)
    let misaligned = LoadCommandHeader {
        cmd: 1,
        cmdsize: 10,
    };
    assert_eq!(misaligned.validate(), Err(Errno::Einval));
}

#[test]
fn load_command_iterator_valid_and_truncated() {
    let lc1 = LoadCommandHeader {
        cmd: 0x19,
        cmdsize: 12,
    };
    let lc2 = LoadCommandHeader {
        cmd: 0x2,
        cmdsize: 8,
    };
    let hdr = sample_header(2, 20);
    let mut image = [0u8; MACH_HEADER_64_SIZE + 20];
    if let (Ok(h_bytes), Ok(c1_bytes), Ok(c2_bytes)) = (hdr.encode(), lc1.encode(), lc2.encode()) {
        if let Some(dst) = image.get_mut(0..32) {
            dst.copy_from_slice(&h_bytes);
        }
        if let Some(dst) = image.get_mut(32..40) {
            dst.copy_from_slice(&c1_bytes);
        }
        if let Some(dst) = image.get_mut(40..44) {
            dst.copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        }
        if let Some(dst) = image.get_mut(44..52) {
            dst.copy_from_slice(&c2_bytes);
        }
    }

    let iter_res = hdr.load_commands(&image);
    assert!(iter_res.is_ok());
    let Ok(mut iter) = iter_res else {
        return;
    };

    assert_eq!(
        iter.next(),
        Some(Ok((lc1, [0xAA, 0xBB, 0xCC, 0xDD].as_slice())))
    );
    assert_eq!(iter.next(), Some(Ok((lc2, [].as_slice()))));
    assert_eq!(iter.next(), None);

    // Truncated command payload
    let mut trunc_iter = LoadCommandIter::new(image.get(32..42).unwrap_or(&[]), 1);
    assert_eq!(trunc_iter.next(), Some(Err(Errno::Einval)));
    assert_eq!(trunc_iter.next(), None);

    // Header load_commands rejects truncated image
    if let Some(short_img) = image.get(0..40) {
        assert_eq!(hdr.load_commands(short_img).err(), Some(Errno::Einval));
    }
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let hdr = sample_header(1, 8);
    assert_eq!(hdr.hash_state(), hdr.hash_state());
    let mut hdr2 = hdr;
    hdr2.flags = hdr2.flags.wrapping_add(1);
    assert_ne!(hdr.hash_state(), hdr2.hash_state());

    let lc = LoadCommandHeader {
        cmd: 0x19,
        cmdsize: 16,
    };
    assert_eq!(lc.hash_state(), lc.hash_state());
    let mut lc2 = lc;
    lc2.cmdsize = 20;
    assert_ne!(lc.hash_state(), lc2.hash_state());
}
