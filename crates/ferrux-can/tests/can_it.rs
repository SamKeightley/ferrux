#![forbid(unsafe_code)]

use ferrux_can::{
    CAN_EFF_FLAG, CAN_EFF_MASK, CAN_ERR_FLAG, CAN_FRAME_LEN, CAN_RTR_FLAG, CAN_SFF_MASK, CANFD_BRS,
    CANFD_ESI, CANFD_FDF, CANFD_FRAME_LEN, CanFdFrame, CanFilter, CanFilterSet, CanFrame,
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

#[test]
fn can_inv_filter_error_frames_rtr_on_fd_id_value_and_padding_zeroing() -> Result<(), Errno> {
    use ferrux_can::CAN_INV_FILTER;

    // 1. CAN_INV_FILTER negates normal matches and never matches error frames.
    let inv = CanFilter {
        can_id: 0x100 | CAN_INV_FILTER,
        can_mask: CAN_SFF_MASK,
    };
    assert!(!inv.matches(0x100));
    assert!(inv.matches(0x101));
    assert!(!inv.matches(CAN_ERR_FLAG | 0x0001));

    // Normal (non-error) filter never matches error frames.
    let normal_all = CanFilter {
        can_id: 0,
        can_mask: 0,
    };
    assert!(normal_all.matches(0x123));
    assert!(!normal_all.matches(CAN_ERR_FLAG | 0x0001));

    // Error filter matches ONLY error frames with overlapping error mask bits.
    let err_flt = CanFilter {
        can_id: 0,
        can_mask: CAN_ERR_FLAG | 0x0004,
    };
    assert!(!err_flt.matches(0x004));
    assert!(err_flt.matches(CAN_ERR_FLAG | 0x0004));
    assert!(!err_flt.matches(CAN_ERR_FLAG | 0x0008));

    // 2. 29-bit id_value mask applies to extended AND error frames.
    let err_frame = CanFrame::new(CAN_ERR_FLAG | 0x1234_5678, &[1, 2])?;
    assert_eq!(err_frame.id_value(), 0x1234_5678);

    // 3. Reject CAN_RTR_FLAG on CAN FD frames in new, encode, and decode.
    assert_eq!(
        CanFdFrame::new(0x123 | CAN_RTR_FLAG, CANFD_FDF, &[1, 2]),
        Err(Errno::Einval)
    );
    let mut bad_fd = CanFdFrame::new(0x123, CANFD_FDF, &[1, 2])?;
    bad_fd.can_id |= CAN_RTR_FLAG;
    let mut fd_buf = [0u8; CANFD_FRAME_LEN];
    assert_eq!(bad_fd.encode(&mut fd_buf), Err(Errno::Einval));
    let mut wire_rtr_fd = [0u8; CANFD_FRAME_LEN];
    if let Some(id_bytes) = wire_rtr_fd.get_mut(..4) {
        id_bytes.copy_from_slice(&(0x123u32 | CAN_RTR_FLAG).to_le_bytes());
    }
    assert_eq!(CanFdFrame::decode(&wire_rtr_fd), Err(Errno::Einval));

    // 4. Padding bytes data[len..] are zeroed on both encode and decode.
    let mut dirty_std = CanFrame::new(0x123, &[0xAA, 0xBB])?;
    dirty_std.data = [0xAA, 0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let mut raw_std = [0xCCu8; CAN_FRAME_LEN];
    dirty_std.encode(&mut raw_std)?;
    assert_eq!(
        raw_std.get(8..16),
        Some([0xAA, 0xBB, 0, 0, 0, 0, 0, 0].as_slice())
    );

    if let Some(tail) = raw_std.get_mut(10..16) {
        tail.fill(0xEE);
    }
    let decoded_std = CanFrame::decode(&raw_std)?;
    assert_eq!(decoded_std.data, [0xAA, 0xBB, 0, 0, 0, 0, 0, 0]);

    let mut dirty_fd = CanFdFrame::new(0x123, CANFD_FDF, &[0x11, 0x22, 0x33])?;
    if let Some(tail) = dirty_fd.data.get_mut(3..) {
        tail.fill(0xDD);
    }
    let mut raw_fd = [0x99u8; CANFD_FRAME_LEN];
    dirty_fd.encode(&mut raw_fd)?;
    assert_eq!(raw_fd.get(11..CANFD_FRAME_LEN), Some([0u8; 61].as_slice()));
    if let Some(tail) = raw_fd.get_mut(11..CANFD_FRAME_LEN) {
        tail.fill(0x77);
    }
    let decoded_fd = CanFdFrame::decode(&raw_fd)?;
    assert_eq!(decoded_fd.data.get(3..), Some([0u8; 61].as_slice()));
    Ok(())
}
