use ferrux_amba::{
    AMBA_CID_MAGIC, AMBA_ID_PL011_R1P5, AMBA_ID_PL061, AmbaCellId, AmbaIdMask, AmbaPeriphId,
    unpack_id_regs,
};
use ferrux_types::Errno;

#[test]
fn pl011_and_pl061_id_roundtrips() {
    let pl011 = AmbaPeriphId::from_regs([0x11, 0x10, 0x24, 0x00]);
    assert_eq!(pl011.part_number, 0x011);
    assert_eq!(pl011.designer, 0x41);
    assert_eq!(pl011.revision, 0x2);
    assert_eq!(pl011.configuration, 0x00);
    assert_eq!(pl011.pack(), AMBA_ID_PL011_R1P5);
    assert_eq!(pl011.to_regs(), [0x11, 0x10, 0x24, 0x00]);

    // Upper reserved bits in the 32-bit registers are ignored.
    let pl061 = AmbaPeriphId::from_regs([0xFFFF_FF61, 0x1234_0010, 0xAA04, 0x00]);
    assert_eq!(pl061.part_number, 0x061);
    assert_eq!(pl061.designer, 0x41);
    assert_eq!(pl061.revision, 0x0);
    assert_eq!(pl061.configuration, 0x00);
    assert_eq!(pl061.pack(), AMBA_ID_PL061);
}

#[test]
fn cid_magic_validation() {
    let cid_regs = unpack_id_regs(AMBA_CID_MAGIC);
    assert_eq!(cid_regs, [0x0D, 0xF0, 0x05, 0xB1]);
    let cid = AmbaCellId::from_regs(cid_regs);
    assert_eq!(cid.map(|c| c.raw()), Ok(AMBA_CID_MAGIC));

    assert_eq!(
        AmbaCellId::from_regs([0x0D, 0xF0, 0x05, 0xB0]),
        Err(Errno::Einval)
    );
    assert_eq!(AmbaCellId::new(0), Err(Errno::Einval));
}

#[test]
fn wildcard_mask_matching_and_hash_state() {
    let pl011 = AmbaPeriphId::unpack(AMBA_ID_PL011_R1P5);
    let pl061 = AmbaPeriphId::unpack(AMBA_ID_PL061);

    // Match any revision of PL011.
    let pl011_mask = AmbaIdMask {
        id: 0x0004_1011,
        mask: 0x000F_FFFF,
    };
    assert!(pl011_mask.matches(&pl011));
    assert!(!pl011_mask.matches(&pl061));

    // Match any ARM PrimeCell (designer == 0x41).
    let arm_mask = AmbaIdMask {
        id: 0x0004_1000,
        mask: 0x000F_F000,
    };
    assert!(arm_mask.matches(&pl011));
    assert!(arm_mask.matches(&pl061));

    assert_eq!(pl011.state_hash(), AmbaPeriphId::unpack(AMBA_ID_PL011_R1P5).state_hash());
    assert_ne!(pl011.state_hash(), pl061.state_hash());
    assert_eq!(
        AmbaCellId::new(AMBA_CID_MAGIC).map(|c| c.state_hash()),
        AmbaCellId::from_regs([0x0D, 0xF0, 0x05, 0xB1]).map(|c| c.state_hash())
    );
}
