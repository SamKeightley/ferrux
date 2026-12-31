use ferrux_memcached::{
    MC_HEADER_LEN, MC_MAGIC_REQ, MC_MAGIC_RESP, MEMCACHED_PORT, MemcachedHeader, OP_ADD, OP_DELETE,
    OP_GET, OP_SET, encode_packet, parse_packet,
};
use ferrux_types::Errno;

#[test]
fn get_set_request_response_round_trips_and_constants() {
    assert_eq!(MEMCACHED_PORT, 11211);
    assert_eq!(MC_HEADER_LEN, 24);
    assert_eq!(OP_ADD, 0x02);
    assert_eq!(OP_DELETE, 0x04);

    // GET request (key only).
    let get_req = MemcachedHeader {
        magic: MC_MAGIC_REQ,
        opcode: OP_GET,
        key_len: 5,
        extras_len: 0,
        data_type: 0,
        vbucket_or_status: 0,
        total_body_len: 5,
        opaque: 0x0102_0304,
        cas: 0,
    };
    let mut buf = [0u8; 128];
    let n_get = encode_packet(&get_req, &[], b"hello", &[], &mut buf).unwrap_or(0);
    assert_eq!(n_get, 29);

    let (hdr, extras, key, val, rem) = match parse_packet(buf.get(..n_get).unwrap_or(&[])) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(hdr, get_req);
    assert!(extras.is_empty());
    assert_eq!(key, b"hello");
    assert!(val.is_empty());
    assert!(rem.is_empty());

    // SET request (extras + key + value) followed by response in a stream.
    let set_req = MemcachedHeader {
        magic: MC_MAGIC_REQ,
        opcode: OP_SET,
        key_len: 3,
        extras_len: 8,
        data_type: 0,
        vbucket_or_status: 0,
        total_body_len: 16,
        opaque: 0xAABB_CCDD,
        cas: 0x0102_0304_0506_0708,
    };
    let set_extras = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x0E, 0x10];
    let set_resp = MemcachedHeader {
        magic: MC_MAGIC_RESP,
        opcode: OP_SET,
        key_len: 0,
        extras_len: 0,
        data_type: 0,
        vbucket_or_status: 0x0000,
        total_body_len: 0,
        opaque: 0xAABB_CCDD,
        cas: 0x1111_2222_3333_4444,
    };

    let n1 = encode_packet(&set_req, &set_extras, b"foo", b"world", &mut buf).unwrap_or(0);
    let n2 = encode_packet(&set_resp, &[], &[], &[], buf.get_mut(n1..).unwrap_or(&mut []))
        .unwrap_or(0);
    let total = n1.saturating_add(n2);

    let (h1, e1, k1, v1, rem1) = match parse_packet(buf.get(..total).unwrap_or(&[])) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(h1, set_req);
    assert_eq!(e1, &set_extras);
    assert_eq!(k1, b"foo");
    assert_eq!(v1, b"world");

    let (h2, e2, k2, v2, rem2) = match parse_packet(rem1) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(h2, set_resp);
    assert!(e2.is_empty());
    assert!(k2.is_empty());
    assert!(v2.is_empty());
    assert!(rem2.is_empty());
}

#[test]
fn invalid_inputs_and_short_buffer() {
    // Too short header.
    assert_eq!(parse_packet(&[MC_MAGIC_REQ; 23]), Err(Errno::Einval));

    // Invalid magic.
    let mut bad_magic = [0u8; 24];
    if let Some(m) = bad_magic.first_mut() {
        *m = 0x7F;
    }
    assert_eq!(parse_packet(&bad_magic), Err(Errno::Einval));

    // extras_len + key_len > total_body_len.
    let mut bad_body = [0u8; 32];
    if let Some(m) = bad_body.first_mut() {
        *m = MC_MAGIC_REQ;
    }
    if let Some(k) = bad_body.get_mut(2..4) {
        k.copy_from_slice(&5u16.to_be_bytes());
    }
    if let Some(e) = bad_body.get_mut(4) {
        *e = 4;
    }
    if let Some(t) = bad_body.get_mut(8..12) {
        t.copy_from_slice(&8u32.to_be_bytes());
    }
    assert_eq!(parse_packet(&bad_body), Err(Errno::Einval));

    // Truncated packet (total_body_len exceeds buffer).
    let mut truncated = [0u8; 26];
    if let Some(m) = truncated.first_mut() {
        *m = MC_MAGIC_REQ;
    }
    if let Some(t) = truncated.get_mut(8..12) {
        t.copy_from_slice(&4u32.to_be_bytes());
    }
    assert_eq!(parse_packet(&truncated), Err(Errno::Einval));

    // Short output buffer on encode.
    let hdr = MemcachedHeader {
        magic: MC_MAGIC_REQ,
        opcode: OP_GET,
        key_len: 0,
        extras_len: 0,
        data_type: 0,
        vbucket_or_status: 0,
        total_body_len: 0,
        opaque: 0,
        cas: 0,
    };
    let mut small = [0u8; 25];
    assert_eq!(
        encode_packet(&hdr, &[], b"ab", &[], &mut small),
        Err(Errno::Enomem)
    );
}