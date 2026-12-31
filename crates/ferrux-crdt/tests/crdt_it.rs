use ferrux_crdt::{
    CRDT_MAGIC, CRDT_TAG_LAMPORT, CRDT_TAG_LWW, CRDT_TAG_VCLOCK, CrdtMsg, LamportClock,
    LwwRegister, VClockEntry, encode_msg, parse_msg,
};
use ferrux_types::Errno;

#[test]
fn crdt_semantics_and_wire_round_trips() {
    assert_eq!(CRDT_MAGIC, 0x4352_4454);
    assert_eq!(CRDT_TAG_LAMPORT, 1);
    assert_eq!(CRDT_TAG_VCLOCK, 2);
    assert_eq!(CRDT_TAG_LWW, 3);

    // Lamport tick & observe
    let mut clk = LamportClock {
        ticks: 0,
        node_id: 7,
    };
    assert_eq!(clk.tick(), 1);
    assert_eq!(clk.observe(10), 11);
    assert_eq!(clk.observe(5), 12);

    // LWW merge & tie-break
    let a = LwwRegister {
        timestamp: 5,
        node_id: 1,
        value: b"old",
    };
    let b = LwwRegister {
        timestamp: 6,
        node_id: 0,
        value: b"newer-ts",
    };
    let c = LwwRegister {
        timestamp: 6,
        node_id: 2,
        value: b"tie-win",
    };
    assert_eq!(a.merge(b), b);
    assert_eq!(b.merge(a), b);
    assert_eq!(b.merge(c), c);
    assert_eq!(c.merge(b), c);

    // Multi-message stream round-trip
    let msgs = [
        CrdtMsg::Lamport(clk),
        CrdtMsg::VClock(VClockEntry {
            node_id: 42,
            counter: 999,
        }),
        CrdtMsg::Lww(c),
    ];

    let mut stream = [0u8; 256];
    let mut written = 0usize;
    for msg in &msgs {
        let dst = match stream.get_mut(written..) {
            Some(s) => s,
            None => panic!("slice out"),
        };
        let n = match encode_msg(msg, dst) {
            Ok(n) => n,
            Err(_) => panic!("encode_msg failed"),
        };
        written = written.saturating_add(n);
    }

    let mut rem = stream.get(..written).unwrap_or(&[]);
    for expected in &msgs {
        let (parsed, next) = match parse_msg(rem) {
            Ok(v) => v,
            Err(_) => panic!("parse_msg failed"),
        };
        assert_eq!(&parsed, expected);
        rem = next;
    }
    assert!(rem.is_empty());
}

#[test]
fn crdt_rejections_and_enomem() {
    // Truncated header
    assert_eq!(parse_msg(&[0u8; 8]), Err(Errno::Einval));

    // Bad magic
    let mut buf = [0u8; 32];
    assert!(
        encode_msg(
            &CrdtMsg::Lamport(LamportClock {
                ticks: 1,
                node_id: 2,
            }),
            &mut buf
        )
        .is_ok()
    );
    buf[0] ^= 0xFF;
    assert_eq!(parse_msg(&buf), Err(Errno::Einval));

    // Unknown tag
    let mut bad_tag = [0u8; 9];
    bad_tag[0..4].copy_from_slice(&CRDT_MAGIC.to_be_bytes());
    bad_tag[4] = 99;
    assert_eq!(parse_msg(&bad_tag), Err(Errno::Einval));

    // Invalid body length for Lamport
    let mut bad_len = [0u8; 13];
    bad_len[0..4].copy_from_slice(&CRDT_MAGIC.to_be_bytes());
    bad_len[4] = CRDT_TAG_LAMPORT;
    bad_len[8] = 4;
    assert_eq!(parse_msg(&bad_len), Err(Errno::Einval));

    // Truncated body
    let mut trunc = [0u8; 15];
    trunc[0..4].copy_from_slice(&CRDT_MAGIC.to_be_bytes());
    trunc[4] = CRDT_TAG_VCLOCK;
    trunc[8] = 12;
    assert_eq!(parse_msg(&trunc), Err(Errno::Einval));

    // Short output buffer on encode
    let mut tiny = [0u8; 20];
    assert_eq!(
        encode_msg(
            &CrdtMsg::Lamport(LamportClock {
                ticks: 1,
                node_id: 2,
            }),
            &mut tiny
        ),
        Err(Errno::Enomem)
    );
}