#![forbid(unsafe_code)]

use ferrux_types::Errno;
use ferrux_virtio_bt::{
    HCI_OCF_MAX, HCI_OGF_MAX, HCI_PKT_ACL, HCI_PKT_CMD, HCI_PKT_EVENT, HCI_PKT_ISO, HCI_PKT_SCO,
    HciAclHdr, HciCmdHdr, HciEventHdr, HciPacketType, HciPacketView, decode_h4_packet,
    encode_acl_packet, encode_cmd_packet, encode_event_packet,
};

#[test]
fn cmd_acl_event_roundtrips() -> Result<(), Errno> {
    let mut buf = [0u8; 64];

    // Command packet (HCI_Reset = OGF 0x03, OCF 0x0003).
    let cmd_hdr = HciCmdHdr::from_ogf_ocf(0x03, 0x0003, 2)?;
    let cmd_payload = [0xaa, 0x55];
    let n = encode_cmd_packet(cmd_hdr, &cmd_payload, &mut buf)?;
    assert_eq!(n, 6);
    assert_eq!(buf.first(), Some(&HCI_PKT_CMD));
    let decoded_cmd = decode_h4_packet(buf.get(..n).ok_or(Errno::Einval)?)?;
    assert_eq!(
        decoded_cmd,
        HciPacketView::Cmd {
            hdr: cmd_hdr,
            payload: &cmd_payload,
        }
    );

    // ACL packet (handle 0x0040, PB=2, BC=0).
    let acl_hdr = HciAclHdr::new((2 << 12) | 0x0040, 3);
    assert_eq!(acl_hdr.handle(), 0x0040);
    assert_eq!(acl_hdr.pb_flag(), 2);
    assert_eq!(acl_hdr.bc_flag(), 0);
    let acl_payload = [0x01, 0x02, 0x03];
    let n = encode_acl_packet(acl_hdr, &acl_payload, &mut buf)?;
    assert_eq!(n, 8);
    assert_eq!(buf.first(), Some(&HCI_PKT_ACL));
    let decoded_acl = decode_h4_packet(buf.get(..n).ok_or(Errno::Einval)?)?;
    assert_eq!(
        decoded_acl,
        HciPacketView::Acl {
            hdr: acl_hdr,
            payload: &acl_payload,
        }
    );

    // Event packet (Command Complete = 0x0e).
    let evt_hdr = HciEventHdr::new(0x0e, 4);
    let evt_payload = [0x01, 0x03, 0x0c, 0x00];
    let n = encode_event_packet(evt_hdr, &evt_payload, &mut buf)?;
    assert_eq!(n, 7);
    assert_eq!(buf.first(), Some(&HCI_PKT_EVENT));
    let decoded_evt = decode_h4_packet(buf.get(..n).ok_or(Errno::Einval)?)?;
    assert_eq!(
        decoded_evt,
        HciPacketView::Event {
            hdr: evt_hdr,
            payload: &evt_payload,
        }
    );

    // SCO and ISO pass-through indicators.
    assert_eq!(HciPacketType::from_u8(HCI_PKT_SCO)?, HciPacketType::Sco);
    assert_eq!(HciPacketType::from_u8(HCI_PKT_ISO)?, HciPacketType::Iso);
    Ok(())
}

#[test]
fn ogf_ocf_extraction_and_bounds() -> Result<(), Errno> {
    let hdr = HciCmdHdr::from_ogf_ocf(HCI_OGF_MAX, HCI_OCF_MAX, 0)?;
    assert_eq!(hdr.opcode, 0xffff);
    assert_eq!(hdr.ogf(), HCI_OGF_MAX);
    assert_eq!(hdr.ocf(), HCI_OCF_MAX);

    let reset = HciCmdHdr::new(0x0c03, 0);
    assert_eq!(reset.ogf(), 0x03);
    assert_eq!(reset.ocf(), 0x0003);

    assert_eq!(HciCmdHdr::from_ogf_ocf(0x40, 0, 0), Err(Errno::Einval));
    assert_eq!(HciCmdHdr::from_ogf_ocf(0, 0x0400, 0), Err(Errno::Einval));
    Ok(())
}

#[test]
fn invalid_packet_type_truncation_and_length_mismatch_rejected() {
    assert_eq!(decode_h4_packet(&[]), Err(Errno::Einval));
    assert_eq!(decode_h4_packet(&[0x00]), Err(Errno::Einval));
    assert_eq!(decode_h4_packet(&[0x06, 0x00, 0x00]), Err(Errno::Einval));

    // Truncated headers.
    assert_eq!(decode_h4_packet(&[HCI_PKT_CMD, 0x03, 0x0c]), Err(Errno::Einval));
    assert_eq!(decode_h4_packet(&[HCI_PKT_ACL, 0x01, 0x00]), Err(Errno::Einval));
    assert_eq!(decode_h4_packet(&[HCI_PKT_EVENT, 0x0e]), Err(Errno::Einval));

    // Payload shorter than declared length.
    assert_eq!(
        decode_h4_packet(&[HCI_PKT_CMD, 0x03, 0x0c, 0x02, 0xaa]),
        Err(Errno::Einval)
    );
    // Payload longer than declared length (trailing byte).
    assert_eq!(
        decode_h4_packet(&[HCI_PKT_EVENT, 0x0e, 0x01, 0x00, 0xff]),
        Err(Errno::Einval)
    );

    // Encode payload length mismatch and short destination buffer.
    let mut small = [0u8; 2];
    let cmd = HciCmdHdr::new(0x0c03, 2);
    assert_eq!(encode_cmd_packet(cmd, &[0x01], &mut [0u8; 16]), Err(Errno::Einval));
    assert_eq!(encode_cmd_packet(cmd, &[0x01, 0x02], &mut small), Err(Errno::Enospc));
    assert_eq!(
        encode_acl_packet(HciAclHdr::new(1, 2), &[0x01], &mut [0u8; 16]),
        Err(Errno::Einval)
    );
    assert_eq!(
        encode_event_packet(HciEventHdr::new(0x0e, 2), &[0x01], &mut [0u8; 16]),
        Err(Errno::Einval)
    );
}

#[test]
fn deterministic_hash_state() -> Result<(), Errno> {
    let hdr = HciEventHdr::new(0x0e, 2);
    let p1 = HciPacketView::Event {
        hdr,
        payload: &[0x01, 0x00],
    };
    let p2 = HciPacketView::Event {
        hdr,
        payload: &[0x01, 0x00],
    };
    let p3 = HciPacketView::Event {
        hdr,
        payload: &[0x01, 0x01],
    };

    assert_eq!(p1.hash_state(), p2.hash_state());
    assert_ne!(p1.hash_state(), p3.hash_state());
    Ok(())
}
