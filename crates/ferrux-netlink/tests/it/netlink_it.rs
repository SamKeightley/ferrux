// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_netlink::{
    NLA_F_NESTED, NLA_HDRLEN, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR,
    NLMSG_HDRLEN, NLMSG_MIN_TYPE, NLMSG_NOOP, NlAttrBuilder, NlAttrIter, NlErrorMsg, NlMsgBuilder,
    NlMsgHdr, NlMsgIter, nla_align, nlmsg_align,
};
use ferrux_types::Errno;

#[test]
fn header_roundtrip_and_alignment_helpers() -> Result<(), Errno> {
    assert_eq!(nlmsg_align(0)?, 0);
    assert_eq!(nlmsg_align(1)?, 4);
    assert_eq!(nlmsg_align(4)?, 4);
    assert_eq!(nlmsg_align(5)?, 8);
    assert_eq!(nla_align(17)?, 20);
    assert_eq!(nlmsg_align(usize::MAX), Err(Errno::Eoverflow));

    let hdr = NlMsgHdr::new(
        NLMSG_MIN_TYPE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP,
        42,
        1337,
        5,
    )?;
    assert_eq!(hdr.len, 21);
    assert_eq!(hdr.payload_len()?, 5);
    assert_eq!(hdr.aligned_len()?, 24);
    assert!(hdr.is_request());
    assert!(hdr.is_ack());
    assert!(hdr.is_dump());
    assert!(!hdr.is_multi());

    let mut raw = [0u8; NLMSG_HDRLEN];
    assert_eq!(hdr.encode(&mut raw)?, NLMSG_HDRLEN);
    let decoded = NlMsgHdr::decode(&raw)?;
    assert_eq!(decoded, hdr);

    // Reject headers with len < NLMSG_HDRLEN or short buffer.
    assert_eq!(NlMsgHdr::decode(&[0u8; 8]), Err(Errno::Einval));
    let mut bad = [0u8; NLMSG_HDRLEN];
    if let Some(len_slot) = bad.get_mut(..4) {
        len_slot.copy_from_slice(&12u32.to_le_bytes());
    }
    assert_eq!(NlMsgHdr::decode(&bad), Err(Errno::Einval));

    Ok(())
}

#[test]
fn msg_builder_padding_and_control_ack_framing() -> Result<(), Errno> {
    let mut buf = [0xAAu8; 256];
    let orig = NlMsgHdr::new(NLMSG_MIN_TYPE, NLM_F_REQUEST | NLM_F_ACK, 7, 99, 3)?;
    let mut builder = NlMsgBuilder::new(&mut buf);

    // 16 + 3 = 19 -> padded to 20 bytes
    assert_eq!(
        builder.write_msg(NLMSG_MIN_TYPE, NLM_F_REQUEST | NLM_F_ACK, 7, 99, b"abc")?,
        20
    );
    // NOOP: 16 bytes
    assert_eq!(builder.write_noop(8, 99)?, 16);
    // ACK: 16 + 20 = 36 bytes
    assert_eq!(builder.write_ack(7, 99, orig)?, 36);
    // Negative errno error: 16 + 20 = 36 bytes
    assert_eq!(builder.write_error(7, 99, -22, orig)?, 36);
    // DONE: 16 + 4 = 20 bytes
    assert_eq!(builder.write_done(7, 99, 0)?, 20);

    let wire = builder.finish();
    assert_eq!(wire.len(), 128);
    // Verify zero-filled alignment padding byte at index 19.
    assert_eq!(wire.get(19), Some(&0));

    let mut iter = NlMsgIter::new(wire);
    let (h1, p1) = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(h1, orig);
    assert_eq!(p1, b"abc");

    let (h2, p2) = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(h2.msg_type, NLMSG_NOOP);
    assert!(p2.is_empty());

    let (h3, p3) = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(h3.msg_type, NLMSG_ERROR);
    let ack = NlErrorMsg::decode(p3)?;
    assert!(ack.is_ack());
    assert_eq!(ack.orig_hdr, orig);

    let (h4, p4) = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(h4.msg_type, NLMSG_ERROR);
    let err = NlErrorMsg::decode(p4)?;
    assert!(!err.is_ack());
    assert_eq!(err.error, -22);
    assert_eq!(err.orig_hdr, orig);

    let (h5, p5) = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(h5.msg_type, NLMSG_DONE);
    assert!(h5.is_multi());
    assert_eq!(p5, &0i32.to_le_bytes());

    assert!(iter.next().is_none());
    Ok(())
}

#[test]
fn nested_tlv_encode_and_decode_with_alignment() -> Result<(), Errno> {
    let mut buf = [0xFFu8; 128];
    let mut builder = NlAttrBuilder::new(&mut buf);
    assert_eq!(builder.write_u32(1, 0x1234_5678)?, 8);
    assert_eq!(builder.write_attr(2, 0, b"lo")?, 8); // 4 + 2 = 6 -> 8 padded
    builder.write_nested(3, |child| {
        let _ = child.write_u32(10, 42)?;
        let _ = child.write_attr(11, 0, b"eth0!")?; // 4 + 5 = 9 -> 12 padded
        Ok(())
    })?;

    let wire = builder.finish();
    let mut iter = NlAttrIter::new(wire);

    let a1 = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(a1.attr_type(), 1);
    assert!(!a1.is_nested());
    assert_eq!(a1.payload, &0x1234_5678u32.to_le_bytes());

    let a2 = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(a2.attr_type(), 2);
    assert_eq!(a2.payload, b"lo");
    assert_eq!(usize::from(a2.nla_len), NLA_HDRLEN.saturating_add(2));

    let a3 = iter.next().ok_or(Errno::Eio)??;
    assert_eq!(a3.attr_type(), 3);
    assert_eq!(a3.raw_type & NLA_F_NESTED, NLA_F_NESTED);
    assert!(a3.is_nested());

    let mut nested = a3.nested_iter()?;
    let c1 = nested.next().ok_or(Errno::Eio)??;
    assert_eq!(c1.attr_type(), 10);
    assert_eq!(c1.payload, &42u32.to_le_bytes());

    let c2 = nested.next().ok_or(Errno::Eio)??;
    assert_eq!(c2.attr_type(), 11);
    assert_eq!(c2.payload, b"eth0!");

    assert!(nested.next().is_none());
    assert!(iter.next().is_none());

    // Calling nested_iter on a non-nested attribute fails.
    assert_eq!(a1.nested_iter().map(|_| ()), Err(Errno::Einval));
    Ok(())
}

#[test]
fn truncated_packets_and_attrs_rejected() -> Result<(), Errno> {
    // Truncated Netlink message payload (header claims 24 bytes, only 20 present).
    let mut msg_buf = [0u8; 20];
    let hdr = NlMsgHdr::new(NLMSG_MIN_TYPE, NLM_F_REQUEST, 1, 2, 8)?;
    let _ = hdr.encode(&mut msg_buf)?;
    let mut m_iter = NlMsgIter::new(&msg_buf);
    assert_eq!(m_iter.next(), Some(Err(Errno::Einval)));
    assert!(m_iter.next().is_none());

    // Unpadded final Netlink message (19 bytes present, aligns to 20) succeeds cleanly.
    let mut unpadded_msg = [0u8; 19];
    let hdr2 = NlMsgHdr::new(NLMSG_MIN_TYPE, NLM_F_REQUEST, 1, 2, 3)?;
    let _ = hdr2.encode(&mut unpadded_msg)?;
    if let Some(p) = unpadded_msg.get_mut(16..19) {
        p.copy_from_slice(b"xyz");
    }
    let mut m_iter2 = NlMsgIter::new(&unpadded_msg);
    assert_eq!(m_iter2.next(), Some(Ok((hdr2, b"xyz".as_slice()))));
    assert!(m_iter2.next().is_none());

    // Unpadded final attribute (6 bytes present, aligns to 8) succeeds cleanly.
    let unpadded_attr = [6u8, 0, 5, 0, b'h', b'i'];
    let mut a_unpadded = NlAttrIter::new(&unpadded_attr);
    let attr = a_unpadded.next().ok_or(Errno::Eio)??;
    assert_eq!(attr.attr_type(), 5);
    assert_eq!(attr.payload, b"hi");
    assert!(a_unpadded.next().is_none());

    // Reserved/non-flag bits in `flags` passed to `write_attr` must be masked off
    // so they cannot corrupt `attr_type`.
    let mut attr_buf = [0u8; 16];
    let mut ab = NlAttrBuilder::new(&mut attr_buf);
    ab.write_attr(7, NLA_F_NESTED | 0x00ff, b"ok")?;
    let mut ab_iter = NlAttrIter::new(ab.finish());
    let masked = ab_iter.next().ok_or(Errno::Eio)??;
    assert_eq!(masked.attr_type(), 7);
    assert!(masked.is_nested());
    assert!(!masked.is_net_byteorder());

    // Truncated attribute header.
    let mut a_iter = NlAttrIter::new(&[0u8; 2]);
    assert_eq!(a_iter.next(), Some(Err(Errno::Einval)));

    // Attribute with nla_len < 4.
    let mut a_iter2 = NlAttrIter::new(&[2, 0, 1, 0]);
    assert_eq!(a_iter2.next(), Some(Err(Errno::Einval)));

    // Truncated attribute payload (claims 10 bytes, only 6 present).
    let mut a_iter3 = NlAttrIter::new(&[10, 0, 1, 0, 0xaa, 0xbb]);
    assert_eq!(a_iter3.next(), Some(Err(Errno::Einval)));

    // Truncated NLMSG_ERROR payload.
    assert_eq!(NlErrorMsg::decode(&[0u8; 8]), Err(Errno::Einval));

    Ok(())
}
