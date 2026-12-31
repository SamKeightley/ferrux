use ferrux_types::Errno;
use ferrux_x509::{AlgId, parse_certificate};

fn der_tlv(tag: u8, val: &[u8], out: &mut [u8], pos: &mut usize) {
    let mut len_bytes = [0u8; 3];
    let len_len = if val.len() < 0x80 {
        if let Some(b) = len_bytes.first_mut() {
            *b = u8::try_from(val.len()).unwrap_or(0);
        }
        1usize
    } else {
        if let Some(b) = len_bytes.first_mut() {
            *b = 0x81;
        }
        if let Some(b) = len_bytes.get_mut(1) {
            *b = u8::try_from(val.len()).unwrap_or(0);
        }
        2usize
    };

    if let Some(t) = out.get_mut(*pos) {
        *t = tag;
    }
    *pos = pos.saturating_add(1);
    if let Some(dst) = out.get_mut(*pos..pos.saturating_add(len_len))
        && let Some(src) = len_bytes.get(..len_len)
    {
        dst.copy_from_slice(src);
    }
    *pos = pos.saturating_add(len_len);
    if let Some(dst) = out.get_mut(*pos..pos.saturating_add(val.len())) {
        dst.copy_from_slice(val);
    }
    *pos = pos.saturating_add(val.len());
}

fn build_synthetic_cert(with_v3: bool, out: &mut [u8]) -> (usize, usize, usize) {
    let oid = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let mut alg_val = [0u8; 16];
    let mut alg_pos = 0usize;
    der_tlv(0x06, &oid, &mut alg_val, &mut alg_pos);
    let alg_slice = alg_val.get(..alg_pos).unwrap_or(&[]);

    let mut tbs_val = [0u8; 128];
    let mut tbs_pos = 0usize;
    if with_v3 {
        let mut ver_int = [0u8; 4];
        let mut ver_pos = 0usize;
        der_tlv(0x02, &[0x02], &mut ver_int, &mut ver_pos); // v3 = 2
        der_tlv(
            0xA0,
            ver_int.get(..ver_pos).unwrap_or(&[]),
            &mut tbs_val,
            &mut tbs_pos,
        );
    }
    der_tlv(0x02, &[0x01, 0x02], &mut tbs_val, &mut tbs_pos); // serial
    der_tlv(0x30, alg_slice, &mut tbs_val, &mut tbs_pos); // sig_alg
    der_tlv(0x30, b"issuer", &mut tbs_val, &mut tbs_pos); // issuer
    der_tlv(0x30, b"valid", &mut tbs_val, &mut tbs_pos); // validity
    der_tlv(0x30, b"subject", &mut tbs_val, &mut tbs_pos); // subject
    der_tlv(0x30, b"spki", &mut tbs_val, &mut tbs_pos); // spki

    let mut outer_val = [0u8; 192];
    let mut outer_pos = 0usize;
    let tbs_start = outer_pos;
    der_tlv(
        0x30,
        tbs_val.get(..tbs_pos).unwrap_or(&[]),
        &mut outer_val,
        &mut outer_pos,
    );
    let tbs_end = outer_pos;
    der_tlv(0x30, alg_slice, &mut outer_val, &mut outer_pos);
    der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF], &mut outer_val, &mut outer_pos);

    let mut cert_pos = 0usize;
    der_tlv(
        0x30,
        outer_val.get(..outer_pos).unwrap_or(&[]),
        out,
        &mut cert_pos,
    );
    (cert_pos, tbs_start, tbs_end)
}

#[test]
fn synthetic_v3_and_v1_certificate_parsing() {
    let oid = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    let mut v3_buf = [0u8; 256];
    let (v3_len, _, _) = build_synthetic_cert(true, &mut v3_buf);
    let v3 = match parse_certificate(v3_buf.get(..v3_len).unwrap_or(&[])) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(v3.version, 2);
    assert_eq!(v3.serial, &[0x01, 0x02]);
    assert_eq!(
        v3.sig_alg,
        AlgId {
            oid: &oid,
            params: &[],
        }
    );
    assert_eq!(v3.outer_sig_alg, v3.sig_alg);
    assert_eq!(v3.issuer_raw, b"\x30\x06issuer");
    assert_eq!(v3.validity_raw, b"\x30\x05valid");
    assert_eq!(v3.subject_raw, b"\x30\x07subject");
    assert_eq!(v3.spki_raw, b"\x30\x04spki");
    assert_eq!(v3.signature_bits, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(v3.tbs_raw.first(), Some(&0x30));

    let mut v1_buf = [0u8; 256];
    let (v1_len, _, _) = build_synthetic_cert(false, &mut v1_buf);
    let v1 = match parse_certificate(v1_buf.get(..v1_len).unwrap_or(&[])) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(v1.version, 0);
    assert_eq!(v1.serial, &[0x01, 0x02]);
    assert_eq!(v1.issuer_raw, b"\x30\x06issuer");
    assert_eq!(v1.subject_raw, b"\x30\x07subject");
}

#[test]
fn rejects_trailing_bytes_wrong_tag_non_minimal_and_truncation() {
    let mut buf = [0u8; 256];
    let (len, _, _) = build_synthetic_cert(true, &mut buf);

    // Trailing byte.
    if let Some(b) = buf.get_mut(len) {
        *b = 0x00;
    }
    assert_eq!(
        parse_certificate(buf.get(..len.saturating_add(1)).unwrap_or(&[])),
        Err(Errno::Einval)
    );

    // Wrong outer tag.
    let mut wrong_tag = buf;
    if let Some(t) = wrong_tag.first_mut() {
        *t = 0x31;
    }
    assert_eq!(
        parse_certificate(wrong_tag.get(..len).unwrap_or(&[])),
        Err(Errno::Einval)
    );

    // Non-minimal length.
    assert_eq!(
        parse_certificate(&[0x30, 0x81, 0x02, 0x05, 0x00]),
        Err(Errno::Einval)
    );

    // Truncated certificate.
    assert_eq!(
        parse_certificate(buf.get(..len.saturating_sub(1)).unwrap_or(&[])),
        Err(Errno::Einval)
    );
}
