use ferrux_rapidio::{
    RIO_DOORBELL_SIZE, RIO_FTYPE_DOORBELL, RIO_FTYPE_MAINTENANCE, RIO_FTYPE_MESSAGE,
    RIO_FTYPE_NREAD, RIO_FTYPE_NWRITE, RIO_FTYPE_RESPONSE, RIO_FTYPE_SWRITE, RIO_TT_8BIT,
    RIO_TT_16BIT, RioDoorbell, RioFtype, pack_ftype_tt_prio,
};
use ferrux_types::Errno;

#[test]
fn doorbell_roundtrip_and_ftype_constants() {
    assert_eq!(RioFtype::from_u8(RIO_FTYPE_NREAD), Some(RioFtype::Nread));
    assert_eq!(RioFtype::from_u8(RIO_FTYPE_NWRITE), Some(RioFtype::Nwrite));
    assert_eq!(RioFtype::from_u8(RIO_FTYPE_SWRITE), Some(RioFtype::Swrite));
    assert_eq!(
        RioFtype::from_u8(RIO_FTYPE_MAINTENANCE),
        Some(RioFtype::Maintenance)
    );
    assert_eq!(
        RioFtype::from_u8(RIO_FTYPE_DOORBELL),
        Some(RioFtype::Doorbell)
    );
    assert_eq!(RioFtype::from_u8(RIO_FTYPE_MESSAGE), Some(RioFtype::Message));
    assert_eq!(
        RioFtype::from_u8(RIO_FTYPE_RESPONSE),
        Some(RioFtype::Response)
    );
    assert_eq!(RioFtype::from_u8(0xF), None);

    let db16 = RioDoorbell::new(RIO_TT_16BIT, 2, 0x0102, 0x0304, 0xABCD).unwrap();
    assert_eq!(db16.ftype(), RioDoorbell::DOORBELL);
    assert_eq!(db16.tt(), RIO_TT_16BIT);
    assert_eq!(db16.prio(), 2);
    assert_eq!(db16.reserved, 0);

    let mut buf = [0u8; RIO_DOORBELL_SIZE];
    assert_eq!(db16.encode(&mut buf), Ok(RIO_DOORBELL_SIZE));
    assert_eq!(buf, [0xA6, 0x01, 0x02, 0x03, 0x04, 0xAB, 0xCD, 0x00]);
    assert_eq!(RioDoorbell::decode(&buf), Ok(db16));

    let db8 = RioDoorbell::new(RIO_TT_8BIT, 1, 0x05, 0x06, 0x1234).unwrap();
    assert_eq!(db8.encode(&mut buf), Ok(RIO_DOORBELL_SIZE));
    assert_eq!(RioDoorbell::decode(&buf), Ok(db8));
}

#[test]
fn ftype_tt_reserved_and_id_validation() {
    // Invalid FTYPE (NREAD instead of DOORBELL).
    let wrong_ftype = pack_ftype_tt_prio(RioDoorbell::NREAD, RIO_TT_16BIT, 0).unwrap();
    assert_eq!(
        RioDoorbell::decode(&[wrong_ftype, 0, 1, 0, 2, 0, 3, 0]),
        Err(Errno::Einval)
    );

    // Invalid TT (2 or 3).
    assert_eq!(
        RioDoorbell::new(2, 0, 1, 2, 3),
        Err(Errno::Einval)
    );
    let bad_tt = pack_ftype_tt_prio(RioDoorbell::DOORBELL, 3, 0).unwrap();
    assert_eq!(
        RioDoorbell::decode(&[bad_tt, 0, 1, 0, 2, 0, 3, 0]),
        Err(Errno::Einval)
    );

    // Non-zero reserved byte rejected on decode and encode.
    let ok_byte = pack_ftype_tt_prio(RioDoorbell::DOORBELL, RIO_TT_16BIT, 0).unwrap();
    assert_eq!(
        RioDoorbell::decode(&[ok_byte, 0, 1, 0, 2, 0, 3, 1]),
        Err(Errno::Einval)
    );
    let mut bad_db = RioDoorbell::new(RIO_TT_16BIT, 0, 1, 2, 3).unwrap();
    bad_db.reserved = 0xFF;
    let mut out = [0u8; RIO_DOORBELL_SIZE];
    assert_eq!(bad_db.encode(&mut out), Err(Errno::Einval));

    // 8-bit TT rejects IDs > 0xFF.
    assert_eq!(
        RioDoorbell::new(RIO_TT_8BIT, 0, 0x0100, 1, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        RioDoorbell::new(RIO_TT_8BIT, 0, 1, 0x0100, 0),
        Err(Errno::Einval)
    );

    // Out-of-range pack arguments rejected.
    assert_eq!(pack_ftype_tt_prio(0x10, 0, 0), Err(Errno::Einval));
    assert_eq!(pack_ftype_tt_prio(0x0A, 4, 0), Err(Errno::Einval));
    assert_eq!(pack_ftype_tt_prio(0x0A, 0, 4), Err(Errno::Einval));
}

#[test]
fn truncation_rejection() {
    assert_eq!(
        RioDoorbell::decode(&[0u8; RIO_DOORBELL_SIZE - 1]),
        Err(Errno::Einval)
    );
    let db = RioDoorbell::new(RIO_TT_16BIT, 0, 1, 2, 3).unwrap();
    let mut short = [0u8; RIO_DOORBELL_SIZE - 1];
    assert_eq!(db.encode(&mut short), Err(Errno::Einval));
}

#[test]
fn hash_state_is_deterministic_and_sensitive() {
    let a = RioDoorbell::new(RIO_TT_16BIT, 1, 10, 20, 0x0042).unwrap();
    let b = RioDoorbell::new(RIO_TT_16BIT, 1, 10, 20, 0x0042).unwrap();
    let c = RioDoorbell::new(RIO_TT_16BIT, 1, 10, 20, 0x0043).unwrap();
    assert_eq!(a.hash_state(), b.hash_state());
    assert_ne!(a.hash_state(), c.hash_state());
}
