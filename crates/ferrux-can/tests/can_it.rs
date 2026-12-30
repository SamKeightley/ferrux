#![forbid(unsafe_code)]

use ferrux_can::{
    CAN_EFF_FLAG, CAN_EFF_MASK, CAN_ERR_FLAG, CAN_FRAME_LEN, CAN_RTR_FLAG, CAN_SFF_MASK,
    CANFD_BRS, CANFD_ESI, CANFD_FDF, CANFD_FRAME_LEN, CanFdFrame, CanFilter, CanFilterSet,
    CanFrame,
};
use ferrux_types::Errno;

#[test]
fn classical_and_fd_frame_roundtrips() -> Result<(), Errno> {
    let std_frame = CanFrame::new(0x123 | CAN_RTR_FLAG, b"abcd")?;
    assert!(!std_frame.is_extended());
    assert!(std_frame.is_rtr());
    assert!(!std_frame.is_error());
    assert_eq!(std_frame.id_value(), 0x123);

    let mut raw = [0u8; CAN_FRAME_LEN];
    assert_eq!(std_frame.encode(&mut raw)?, CAN_FRAME_LEN);
    assert_eq!(CanFrame::decode(&raw)?, std_frame);

    let ext_id = 0x1ABC_DEF0 | CAN_EFF_FLAG;
    let payload = [0x5Au8; 64];
    let fd_frame = CanFdFrame::new(ext_id, CANFD_BRS | CANFD_ESI | CANFD_FDF, &payload)?;
    assert!(fd_frame.is_extended());
    assert_eq!(fd_frame.id_value(), 0x1ABC_DEF0);

    let mut fd_raw = [0u8; CANFD_FRAME_LEN];
    assert_eq!(fd_frame.encode(&mut fd_raw)?, CANFD_FRAME_LEN);
    assert_eq!(CanFdFrame::decode(&fd_raw)?, fd_frame);

    // Error frame flag allowed with >11-bit error mask.
    let err_frame = CanFrame::new(CAN_ERR_FLAG | 0x0010_0001, &[1, 2])?;
    assert!(err_frame.is_error());
    Ok(())
}

#[test]
fn invalid_dlc_len_flags_and_id_rejected() -> Result<(), Errno> {
    // Standard ID exceeding 11-bit mask rejected.
    assert_eq!(CanFrame::new(0x800, &[]), Err(Errno::Einval));
    assert_eq!(CanFrame::new(0x123, &[0u8; 9]), Err(Errno::Einval));

    // Corrupted classical DLC > 8 rejected on decode.
    let mut bad_std = [0u8; CAN_FRAME_LEN];
    if let Some(b) = bad_std.get_mut(4) {
        *b = 9;
    }
    assert_eq!(CanFrame::decode(&bad_std), Err(Errno::Einval));
    assert_eq!(CanFrame::decode(&[0u8; 8]), Err(Errno::Einval));

    // FD len > 64 or unknown flag rejected.
    assert_eq!(CanFdFrame::new(0x100, 0, &[0u8; 65]), Err(Errno::Einval));
    assert_eq!(CanFdFrame::new(0x100, 0x80, &[]), Err(Errno::Einval));
    let mut bad_fd = [0u8; CANFD_FRAME_LEN];
    if let Some(b) = bad_fd.get_mut(4) {
        *b = 65;
    }
    assert_eq!(CanFdFrame::decode(&bad_fd), Err(Errno::Einval));
    assert_eq!(CanFdFrame::decode(&[0u8; 16]), Err(Errno::Einval));

    Ok(())
}

#[test]
fn filter_matching_and_capacity_limits() -> Result<(), Errno> {
    let mut set = CanFilterSet::<2>::new();
    assert!(set.is_empty());

    // Match standard IDs 0x100..=0x10F.
    set.add(CanFilter {
        can_id: 0x100,
        can_mask: CAN_SFF_MASK & !0x0F,
    })?;
    // Match exact extended frame ID.
    set.add(CanFilter {
        can_id: 0x1234_5678 | CAN_EFF_FLAG,
        can_mask: CAN_EFF_FLAG | CAN_EFF_MASK,
    })?;
    assert_eq!(
        set.add(CanFilter {
            can_id: 0x200,
            can_mask: CAN_SFF_MASK,
        }),
        Err(Errno::Enospc)
    );

    assert!(set.matches(0x100));
    assert!(set.matches(0x10F));
    assert!(!set.matches(0x110));
    assert!(set.matches(0x1234_5678 | CAN_EFF_FLAG));
    assert!(!set.matches(0x1234_5678));
    assert_eq!(set.len(), 2);
    Ok(())
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let f1 = CanFrame::new(0x321, b"hi")?;
    let f2 = CanFrame::new(0x321, b"hi")?;
    let f3 = CanFrame::new(0x321, b"hj")?;
    assert_eq!(f1.hash_state(), f2.hash_state());
    assert_ne!(f1.hash_state(), f3.hash_state());

    let fd1 = CanFdFrame::new(0x100 | CAN_EFF_FLAG, CANFD_BRS, b"payload")?;
    let fd2 = CanFdFrame::new(0x100 | CAN_EFF_FLAG, CANFD_BRS, b"payload")?;
    let fd3 = CanFdFrame::new(0x100 | CAN_EFF_FLAG, CANFD_ESI, b"payload")?;
    assert_eq!(fd1.hash_state(), fd2.hash_state());
    assert_ne!(fd1.hash_state(), fd3.hash_state());

    let mut s1 = CanFilterSet::<4>::new();
    let mut s2 = CanFilterSet::<4>::new();
    let mut s3 = CanFilterSet::<4>::new();
    s1.add(CanFilter {
        can_id: 0x100,
        can_mask: 0x7FF,
    })?;
    s2.add(CanFilter {
        can_id: 0x100,
        can_mask: 0x7FF,
    })?;
    s3.add(CanFilter {
        can_id: 0x101,
        can_mask: 0x7FF,
    })?;
    assert_eq!(s1.hash_state(), s2.hash_state());
    assert_ne!(s1.hash_state(), s3.hash_state());
    Ok(())
}
