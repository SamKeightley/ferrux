#![forbid(unsafe_code)]

use ferrux_types::Errno;
use ferrux_wasm::{
    WASM_HEADER_LEN, WasmHeader, WasmSectionId, WasmSectionIter, decode_uleb128_u32,
    encode_uleb128_u32,
};

#[test]
fn header_roundtrip_and_validation() -> Result<(), Errno> {
    let hdr = WasmHeader::v1();
    let mut raw = [0u8; WASM_HEADER_LEN];
    assert_eq!(hdr.encode(&mut raw)?, WASM_HEADER_LEN);
    assert_eq!(WasmHeader::decode(&raw)?, hdr);

    let mut bad_magic = raw;
    if let Some(b) = bad_magic.get_mut(0) {
        *b = b'!';
    }
    assert_eq!(WasmHeader::decode(&bad_magic), Err(Errno::Einval));

    let mut bad_ver = raw;
    if let Some(b) = bad_ver.get_mut(4) {
        *b = 2;
    }
    assert_eq!(WasmHeader::decode(&bad_ver), Err(Errno::Einval));

    assert_eq!(WasmHeader::decode(&[0u8; 4]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn uleb128_roundtrip_and_overflow() -> Result<(), Errno> {
    let mut buf = [0u8; 8];
    for val in [0u32, 1, 127, 128, 16_384, 624_485, u32::MAX] {
        let written = encode_uleb128_u32(val, &mut buf)?;
        let slice = buf.get(..written).ok_or(Errno::Einval)?;
        let (decoded, consumed) = decode_uleb128_u32(slice)?;
        assert_eq!(decoded, val);
        assert_eq!(consumed, written);
    }

    // 5th byte > 0x0F overflows u32.
    assert_eq!(
        decode_uleb128_u32(&[0x80, 0x80, 0x80, 0x80, 0x10]),
        Err(Errno::Eoverflow)
    );
    // Truncated multi-byte encoding.
    assert_eq!(decode_uleb128_u32(&[0x80]), Err(Errno::Einval));
    Ok(())
}

#[test]
fn section_iteration_truncation_and_hash_state() -> Result<(), Errno> {
    // Header + Type section (id=1, len=2, payload=[0xAA, 0xBB]) + Custom (id=0, len=1, payload=[0xCC])
    let module = [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, // header
        0x01, 0x02, 0xAA, 0xBB, // Type
        0x00, 0x01, 0xCC, // Custom
    ];
    let mut iter = WasmSectionIter::new(&module)?;
    let s1 = iter.next().ok_or(Errno::Einval)??;
    assert_eq!(s1.id, WasmSectionId::Type);
    assert_eq!(s1.payload, &[0xAA, 0xBB]);
    assert_eq!(s1.id.as_u8(), 1);

    let s2 = iter.next().ok_or(Errno::Einval)??;
    assert_eq!(s2.id, WasmSectionId::Custom);
    assert_eq!(s2.payload, &[0xCC]);

    assert!(iter.next().is_none());

    // Hash determinism
    assert_eq!(s1.hash_state(), s1.hash_state());
    assert_ne!(s1.hash_state(), s2.hash_state());
    assert_eq!(WasmHeader::v1().hash_state(), WasmHeader::v1().hash_state());

    // Truncated payload
    let truncated = [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, // header
        0x03, 0x05, 0x01, 0x02, // claims 5 bytes, only 2 present
    ];
    let mut bad_iter = WasmSectionIter::new(&truncated)?;
    assert_eq!(bad_iter.next(), Some(Err(Errno::Einval)));
    assert!(bad_iter.next().is_none());

    Ok(())
}
