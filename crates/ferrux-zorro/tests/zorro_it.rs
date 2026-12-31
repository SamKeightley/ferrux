use ferrux_types::Errno;
use ferrux_zorro::{
    ERFF_EXTENDED, ERFF_MEMSPACE, ERT_ZORROII, ERT_ZORROIII, ExpansionRom, ZorroId, ZorroType,
    decode_board_size,
};

#[test]
fn zorro_id_pack_unpack_roundtrip() {
    let id = ZorroId {
        manufacturer: 0x07E1,
        product: 0x17,
        epc: 0x03,
    };
    let packed = id.pack();
    assert_eq!(packed, 0x07E1_1703);
    assert_eq!(ZorroId::unpack(packed), id);
}

#[test]
fn zorro_ii_and_iii_size_decoding() {
    let z2_expected = [
        8 * 1024 * 1024,
        64 * 1024,
        128 * 1024,
        256 * 1024,
        512 * 1024,
        1024 * 1024,
        2 * 1024 * 1024,
        4 * 1024 * 1024,
    ];
    for (code, expected) in z2_expected.iter().enumerate() {
        assert_eq!(decode_board_size(ZorroType::ZorroII, code as u8), Ok(*expected));
    }

    let z3_expected = [
        16 * 1024 * 1024,
        32 * 1024 * 1024,
        64 * 1024 * 1024,
        128 * 1024 * 1024,
        256 * 1024 * 1024,
        512 * 1024 * 1024,
        1024 * 1024 * 1024,
    ];
    for (code, expected) in z3_expected.iter().enumerate() {
        assert_eq!(
            decode_board_size(ZorroType::ZorroIII, code as u8),
            Ok(*expected)
        );
    }
    assert_eq!(decode_board_size(ZorroType::ZorroIII, 7), Err(Errno::Einval));
}

#[test]
fn expansion_rom_validation_and_hash_state() {
    let id = ZorroId::unpack(0x0202_0601);

    // Invalid board type (neither ERT_ZORROII nor ERT_ZORROIII).
    assert_eq!(ExpansionRom::new(0x00, 0, id), Err(Errno::Einval));
    assert_eq!(ExpansionRom::new(0x40, 0, id), Err(Errno::Einval));

    // Invalid reserved flag bit rejected.
    assert_eq!(ExpansionRom::new(ERT_ZORROII | 1, 0x01, id), Err(Errno::Einval));

    // Invalid Zorro III size code 7 rejected.
    assert_eq!(
        ExpansionRom::new(ERT_ZORROIII | 7, ERFF_MEMSPACE, id),
        Err(Errno::Einval)
    );

    let r1 = ExpansionRom::new(ERT_ZORROII | 3, ERFF_EXTENDED, id);
    let r2 = ExpansionRom::new(ERT_ZORROII | 3, ERFF_EXTENDED, id);
    let r3 = ExpansionRom::new(ERT_ZORROIII | 2, ERFF_MEMSPACE, id);

    assert_eq!(r1.and_then(|r| r.board_size()), Ok(256 * 1024));
    assert_eq!(r3.and_then(|r| r.board_size()), Ok(64 * 1024 * 1024));
    assert_eq!(r1.map(|r| r.state_hash()), r2.map(|r| r.state_hash()));
    assert_ne!(r1.map(|r| r.state_hash()), r3.map(|r| r.state_hash()));
}
