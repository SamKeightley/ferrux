use ferrux_smb::{SMB_PORT, SMB2_HEADER_LEN, SMB2_PROTOCOL_ID, Smb2Header, parse_netbios_frame};
use ferrux_types::Errno;

#[test]
fn netbios_and_smb2_header_round_trip() {
    assert_eq!(SMB_PORT, 445);
    assert_eq!(SMB2_HEADER_LEN, 64);
    assert_eq!(SMB2_PROTOCOL_ID, [0xFE, b'S', b'M', b'B']);

    let header = Smb2Header {
        credit_charge: 1,
        status: 0xC000_0022,
        command: 0x0003,
        credits: 31,
        flags: 0x0000_0008,
        next_command: 0,
        message_id: 0x0102_0304_0506_0708,
        tree_id: 0x1122_3344,
        session_id: 0xAABB_CCDD_EEFF_0011,
        signature: [0x5A; 16],
    };

    let body = b"smb-body";
    let mut framed = [0u8; 80];
    let payload_len = SMB2_HEADER_LEN.saturating_add(body.len());
    let len_be = u32::try_from(payload_len).unwrap_or(0).to_be_bytes();
    if let Some(nb) = framed.get_mut(0..4) {
        nb.copy_from_slice(&[
            0x00,
            *len_be.get(1).unwrap_or(&0),
            *len_be.get(2).unwrap_or(&0),
            *len_be.get(3).unwrap_or(&0),
        ]);
    }
    let written = header
        .encode_header(framed.get_mut(4..).unwrap_or(&mut []))
        .unwrap_or(0);
    assert_eq!(written, SMB2_HEADER_LEN);
    if let Some(b) = framed.get_mut(68..76) {
        b.copy_from_slice(body);
    }
    if let Some(extra) = framed.get_mut(76..80) {
        extra.copy_from_slice(b"next");
    }

    let (smb_payload, rem) = match parse_netbios_frame(&framed) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(smb_payload.len(), payload_len);
    assert_eq!(rem, b"next");

    let (parsed, parsed_body) = match Smb2Header::parse_header(smb_payload) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(parsed, header);
    assert_eq!(parsed_body, body);
}

#[test]
fn invalid_inputs_and_short_buffer() {
    // NetBIOS frame too short.
    assert_eq!(parse_netbios_frame(&[0x00, 0x00, 0x01]), Err(Errno::Einval));
    // Non-zero session message byte.
    assert_eq!(
        parse_netbios_frame(&[0x81, 0x00, 0x00, 0x00]),
        Err(Errno::Einval)
    );
    // Truncated NetBIOS frame.
    assert_eq!(
        parse_netbios_frame(&[0x00, 0x00, 0x00, 0x08, 1, 2, 3, 4]),
        Err(Errno::Einval)
    );

    // SMB2 header too short.
    assert_eq!(Smb2Header::parse_header(&[0u8; 63]), Err(Errno::Einval));

    // Invalid protocol magic.
    let mut bad_magic = [0u8; 64];
    if let Some(m) = bad_magic.get_mut(0..4) {
        m.copy_from_slice(&[0xFF, b'S', b'M', b'B']);
    }
    if let Some(s) = bad_magic.get_mut(4..6) {
        s.copy_from_slice(&64u16.to_le_bytes());
    }
    assert_eq!(Smb2Header::parse_header(&bad_magic), Err(Errno::Einval));

    // Invalid structure_size.
    let mut bad_size = [0u8; 64];
    if let Some(m) = bad_size.get_mut(0..4) {
        m.copy_from_slice(&SMB2_PROTOCOL_ID);
    }
    if let Some(s) = bad_size.get_mut(4..6) {
        s.copy_from_slice(&65u16.to_le_bytes());
    }
    assert_eq!(Smb2Header::parse_header(&bad_size), Err(Errno::Einval));

    // Short output buffer on encode.
    let hdr = Smb2Header {
        credit_charge: 0,
        status: 0,
        command: 0,
        credits: 0,
        flags: 0,
        next_command: 0,
        message_id: 0,
        tree_id: 0,
        session_id: 0,
        signature: [0u8; 16],
    };
    let mut small = [0u8; 63];
    assert_eq!(hdr.encode_header(&mut small), Err(Errno::Enomem));
}
