use ferrux_raft::{
    AppendEntriesResp, RAFT_MAGIC, RAFT_MSG_APPEND_ENTRIES, RAFT_MSG_APPEND_ENTRIES_RESP,
    RAFT_MSG_REQUEST_VOTE, RAFT_MSG_REQUEST_VOTE_RESP, RaftMsg, RequestVote, RequestVoteResp,
    encode_msg, parse_msg,
};
use ferrux_types::Errno;

#[test]
fn all_message_types_round_trip_and_constants() {
    assert_eq!(RAFT_MAGIC, 0x5241_4654);
    assert_eq!(RAFT_MSG_REQUEST_VOTE, 1);
    assert_eq!(RAFT_MSG_REQUEST_VOTE_RESP, 2);
    assert_eq!(RAFT_MSG_APPEND_ENTRIES, 3);
    assert_eq!(RAFT_MSG_APPEND_ENTRIES_RESP, 4);

    let msgs: &[RaftMsg<'_>] = &[
        RaftMsg::RequestVote(RequestVote {
            term: 7,
            candidate_id: 2,
            last_log_index: 100,
            last_log_term: 6,
        }),
        RaftMsg::RequestVoteResp(RequestVoteResp {
            term: 7,
            vote_granted: true,
        }),
        RaftMsg::AppendEntriesHeader {
            term: 8,
            leader_id: 2,
            prev_log_index: 100,
            prev_log_term: 6,
            leader_commit: 99,
            entries: b"entry-bytes",
        },
        RaftMsg::AppendEntriesResp(AppendEntriesResp {
            term: 8,
            success: false,
            match_index: 98,
        }),
    ];

    let mut buf = [0u8; 128];
    for msg in msgs {
        let n = encode_msg(msg, &mut buf).unwrap_or(0);
        let (parsed, rem) = match parse_msg(buf.get(..n).unwrap_or(&[])) {
            Ok(v) => v,
            Err(e) => {
                assert_eq!(Err::<(), Errno>(e), Ok(()));
                return;
            }
        };
        assert_eq!(&parsed, msg);
        assert!(rem.is_empty());
    }
}

#[test]
fn multi_message_stream_remainder() {
    let m1 = RaftMsg::RequestVoteResp(RequestVoteResp {
        term: 3,
        vote_granted: false,
    });
    let m2 = RaftMsg::AppendEntriesResp(AppendEntriesResp {
        term: 3,
        success: true,
        match_index: 42,
    });

    let mut stream = [0u8; 64];
    let n1 = encode_msg(&m1, &mut stream).unwrap_or(0);
    let n2 = encode_msg(&m2, stream.get_mut(n1..).unwrap_or(&mut [])).unwrap_or(0);
    let total = n1.saturating_add(n2);

    let (p1, rem1) = match parse_msg(stream.get(..total).unwrap_or(&[])) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(p1, m1);

    let (p2, rem2) = match parse_msg(rem1) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), Errno>(e), Ok(()));
            return;
        }
    };
    assert_eq!(p2, m2);
    assert!(rem2.is_empty());
}

#[test]
fn invalid_inputs_and_short_buffer() {
    // Too short header.
    assert_eq!(parse_msg(&[0u8; 8]), Err(Errno::Einval));

    // Invalid magic.
    let mut bad_magic = [0u8; 18];
    if let Some(m) = bad_magic.get_mut(0..4) {
        m.copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    }
    assert_eq!(parse_msg(&bad_magic), Err(Errno::Einval));

    // Unknown msg_type.
    let mut bad_type = [0u8; 9];
    if let Some(m) = bad_type.get_mut(0..4) {
        m.copy_from_slice(&RAFT_MAGIC.to_be_bytes());
    }
    if let Some(t) = bad_type.get_mut(4) {
        *t = 99;
    }
    assert_eq!(parse_msg(&bad_type), Err(Errno::Einval));

    // Invalid boolean value in RequestVoteResp.
    let mut bad_bool = [0u8; 18];
    if let Some(m) = bad_bool.get_mut(0..4) {
        m.copy_from_slice(&RAFT_MAGIC.to_be_bytes());
    }
    if let Some(t) = bad_bool.get_mut(4) {
        *t = RAFT_MSG_REQUEST_VOTE_RESP;
    }
    if let Some(l) = bad_bool.get_mut(5..9) {
        l.copy_from_slice(&9u32.to_be_bytes());
    }
    if let Some(b) = bad_bool.get_mut(17) {
        *b = 2;
    }
    assert_eq!(parse_msg(&bad_bool), Err(Errno::Einval));

    // Truncated body.
    let mut trunc = [0u8; 20];
    if let Some(m) = trunc.get_mut(0..4) {
        m.copy_from_slice(&RAFT_MAGIC.to_be_bytes());
    }
    if let Some(t) = trunc.get_mut(4) {
        *t = RAFT_MSG_REQUEST_VOTE;
    }
    if let Some(l) = trunc.get_mut(5..9) {
        l.copy_from_slice(&32u32.to_be_bytes());
    }
    assert_eq!(parse_msg(&trunc), Err(Errno::Einval));

    // Short output buffer on encode.
    let msg = RaftMsg::RequestVoteResp(RequestVoteResp {
        term: 1,
        vote_granted: true,
    });
    let mut small = [0u8; 17];
    assert_eq!(encode_msg(&msg, &mut small), Err(Errno::Enomem));
}
