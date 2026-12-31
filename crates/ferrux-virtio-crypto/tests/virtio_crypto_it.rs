use ferrux_types::Errno;
use ferrux_virtio_crypto::{
    BADMSG, CIPHER_CREATE_SESSION, CIPHER_DESTROY_SESSION, CryptoSession, CryptoSessionTable,
    CryptoStatus, ERR, HASH_CREATE_SESSION, INVSESS, NOTSUPP, OK, VIRTIO_CRYPTO_CTRL_HDR_LEN,
    VirtioCryptoOpCtrlReqHeader,
};

#[test]
fn header_roundtrip_status_and_invalid_opcode() {
    for opcode in [
        CIPHER_CREATE_SESSION,
        CIPHER_DESTROY_SESSION,
        HASH_CREATE_SESSION,
    ] {
        let hdr = VirtioCryptoOpCtrlReqHeader {
            opcode,
            algo: 3,
            flag: 1,
        };
        let mut buf = [0u8; VIRTIO_CRYPTO_CTRL_HDR_LEN];
        assert_eq!(hdr.encode(&mut buf), Ok(VIRTIO_CRYPTO_CTRL_HDR_LEN));
        assert_eq!(VirtioCryptoOpCtrlReqHeader::decode(&buf), Ok(hdr));
    }

    // Short buffer rejected.
    assert_eq!(
        VirtioCryptoOpCtrlReqHeader::decode(&[0u8; VIRTIO_CRYPTO_CTRL_HDR_LEN - 1]),
        Err(Errno::Einval)
    );

    // Invalid opcode rejected on encode and decode.
    let bad = VirtioCryptoOpCtrlReqHeader {
        opcode: 0xFFFF,
        algo: 0,
        flag: 0,
    };
    let mut out = [0u8; VIRTIO_CRYPTO_CTRL_HDR_LEN];
    assert_eq!(bad.encode(&mut out), Err(Errno::Einval));
    assert_eq!(VirtioCryptoOpCtrlReqHeader::decode(&[0xFF; 12]), Err(Errno::Einval));

    // Status constants roundtrip.
    assert_eq!(CryptoStatus::from_raw(OK), Ok(CryptoStatus::Ok));
    assert_eq!(CryptoStatus::from_raw(ERR), Ok(CryptoStatus::Err));
    assert_eq!(CryptoStatus::from_raw(BADMSG), Ok(CryptoStatus::BadMsg));
    assert_eq!(CryptoStatus::from_raw(NOTSUPP), Ok(CryptoStatus::NotSupp));
    assert_eq!(CryptoStatus::from_raw(INVSESS), Ok(CryptoStatus::InvSess));
    assert_eq!(CryptoStatus::from_raw(99), Err(Errno::Einval));
}

#[test]
fn session_create_lookup_destroy_and_key_bounds() {
    let mut tbl: CryptoSessionTable<2> = CryptoSessionTable::new();
    assert!(tbl.is_empty());

    // Invalid key lengths rejected with EINVAL.
    assert_eq!(tbl.create_session(1, 0), Err(Errno::Einval));
    assert_eq!(tbl.create_session(1, 15), Err(Errno::Einval));
    assert_eq!(tbl.create_session(1, 64), Err(Errno::Einval));

    let s1 = tbl.create_session(1, 16);
    let s2 = tbl.create_session(2, 32);
    assert_eq!(s1, Ok(1));
    assert_eq!(s2, Ok(2));
    assert_eq!(tbl.len(), 2);

    // Table full -> ENOSPC.
    assert_eq!(tbl.create_session(3, 24), Err(Errno::Enospc));

    assert_eq!(
        tbl.get_session(1),
        Some(&CryptoSession {
            id: 1,
            algo: 1,
            key_len: 16,
        })
    );

    assert_eq!(tbl.destroy_session(1), Ok(()));
    assert_eq!(tbl.destroy_session(1), Err(Errno::Enoent));
    assert_eq!(tbl.get_session(1), None);
    assert_eq!(tbl.len(), 1);
    assert_eq!(tbl.create_session(4, 24), Ok(3));
}

#[test]
fn hash_state_is_deterministic() {
    let mut t1: CryptoSessionTable<4> = CryptoSessionTable::new();
    let mut t2: CryptoSessionTable<4> = CryptoSessionTable::new();

    assert_eq!(t1.create_session(1, 16), Ok(1));
    assert_eq!(t1.create_session(2, 32), Ok(2));

    assert_eq!(t2.create_session(1, 16), Ok(1));
    assert_eq!(t2.create_session(2, 32), Ok(2));

    assert_eq!(t1.state_hash(), t2.state_hash());
    assert_eq!(t2.destroy_session(1), Ok(()));
    assert_ne!(t1.state_hash(), t2.state_hash());
}
