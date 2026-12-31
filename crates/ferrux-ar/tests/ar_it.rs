use ferrux_ar::{
    AR_GLOBAL_MAGIC, AR_MEMBER_HEADER_SIZE, ArMemberHeader, align2, check_global_magic,
};
use ferrux_types::Errno;

fn sample_member() -> ArMemberHeader {
    let mut name = [b' '; 16];
    if let Some(dst) = name.get_mut(0..7) {
        dst.copy_from_slice(b"lib.o/ ");
    }
    ArMemberHeader {
        name,
        mtime: 1_700_000_000,
        uid: 1000,
        gid: 1000,
        mode: 0o100644,
        size: 123,
    }
}

#[test]
fn global_magic_and_align2() {
    assert!(check_global_magic(&AR_GLOBAL_MAGIC).is_ok());
    assert!(check_global_magic(b"!<arch>\nextra").is_ok());
    assert_eq!(check_global_magic(b"!<arch>"), Err(Errno::Einval));
    assert_eq!(check_global_magic(b"BADMAGIC"), Err(Errno::Einval));

    assert_eq!(align2(0), Ok(0));
    assert_eq!(align2(1), Ok(2));
    assert_eq!(align2(12), Ok(12));
    assert_eq!(align2(123), Ok(124));
    assert_eq!(align2(u64::MAX), Err(Errno::Einval));
}

#[test]
fn member_header_roundtrip_and_name_trim() {
    let hdr = sample_member();
    assert_eq!(hdr.name_trimmed(), b"lib.o/");

    let enc_res = hdr.encode();
    assert!(enc_res.is_ok());
    let Ok(enc) = enc_res else {
        return;
    };
    assert_eq!(enc.len(), AR_MEMBER_HEADER_SIZE);
    assert_eq!(enc.get(58..60), Some([0x60, 0x0A].as_slice()));

    assert_eq!(ArMemberHeader::decode(&enc), Ok(hdr));

    // Short buffer rejected
    if let Some(short) = enc.get(0..AR_MEMBER_HEADER_SIZE.saturating_sub(1)) {
        assert_eq!(ArMemberHeader::decode(short), Err(Errno::Einval));
    }
}

#[test]
fn rejects_bad_terminator_decimal_and_octal_fields() {
    let hdr = sample_member();
    let Ok(valid) = hdr.encode() else {
        return;
    };

    // Bad terminator
    let mut bad_term = valid;
    if let Some(slot) = bad_term.get_mut(59) {
        *slot = 0x00;
    }
    assert_eq!(ArMemberHeader::decode(&bad_term), Err(Errno::Einval));

    // Invalid decimal digit in size field
    let mut bad_dec = valid;
    if let Some(slot) = bad_dec.get_mut(48) {
        *slot = b'A';
    }
    assert_eq!(ArMemberHeader::decode(&bad_dec), Err(Errno::Einval));

    // Invalid octal digit ('8') in mode field
    let mut bad_oct = valid;
    if let Some(slot) = bad_oct.get_mut(40) {
        *slot = b'8';
    }
    assert_eq!(ArMemberHeader::decode(&bad_oct), Err(Errno::Einval));

    // Blank mtime field rejected
    let mut blank_mtime = valid;
    if let Some(dst) = blank_mtime.get_mut(16..28) {
        dst.fill(b' ');
    }
    assert_eq!(ArMemberHeader::decode(&blank_mtime), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let base = sample_member();
    let h1 = base.hash_state();
    let h2 = base.hash_state();
    assert_eq!(h1, h2);

    let mut changed = base;
    changed.size = changed.size.saturating_add(1);
    assert_ne!(h1, changed.hash_state());
}
