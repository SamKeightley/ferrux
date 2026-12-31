//! Deterministic, zero-allocation Raft Consensus RPC frame codec
//! (big-endian network order, borrowing log entry bytes from input).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::Errno;

/// 4-byte ASCII magic prefix (`b"RAFT"`).
pub const RAFT_MAGIC: u32 = 0x5241_4654;
/// Message type tag for `RequestVote`.
pub const RAFT_MSG_REQUEST_VOTE: u8 = 1;
/// Message type tag for `RequestVoteResp`.
pub const RAFT_MSG_REQUEST_VOTE_RESP: u8 = 2;
/// Message type tag for `AppendEntriesHeader`.
pub const RAFT_MSG_APPEND_ENTRIES: u8 = 3;
/// Message type tag for `AppendEntriesResp`.
pub const RAFT_MSG_APPEND_ENTRIES_RESP: u8 = 4;

const FRAME_HDR_LEN: usize = 9;
const RV_BODY_LEN: usize = 32;
const RVR_BODY_LEN: usize = 9;
const AER_BODY_LEN: usize = 17;
const AE_HDR_LEN: usize = 40;

/// Raft `RequestVote` RPC payload (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestVote {
    /// Candidate's term.
    pub term: u64,
    /// Candidate requesting the vote.
    pub candidate_id: u64,
    /// Index of candidate's last log entry.
    pub last_log_index: u64,
    /// Term of candidate's last log entry.
    pub last_log_term: u64,
}

/// Raft `RequestVote` RPC response payload (9 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestVoteResp {
    /// Current term, for candidate to update itself.
    pub term: u64,
    /// `true` means candidate received the vote.
    pub vote_granted: bool,
}

/// Raft `AppendEntries` RPC response payload (17 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendEntriesResp {
    /// Current term, for leader to update itself.
    pub term: u64,
    /// `true` if follower contained entry matching `prev_log_index` and `prev_log_term`.
    pub success: bool,
    /// Highest log index known to be replicated on the follower.
    pub match_index: u64,
}

/// Tagged Raft consensus RPC message borrowing `entries` from input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaftMsg<'a> {
    /// `RequestVote` RPC.
    RequestVote(RequestVote),
    /// `RequestVote` response.
    RequestVoteResp(RequestVoteResp),
    /// `AppendEntries` RPC header plus borrowed raw log entry bytes.
    AppendEntriesHeader {
        /// Leader's term.
        term: u64,
        /// Leader identifier.
        leader_id: u64,
        /// Index of log entry immediately preceding new ones.
        prev_log_index: u64,
        /// Term of `prev_log_index` entry.
        prev_log_term: u64,
        /// Leader's `commit_index`.
        leader_commit: u64,
        /// Borrowed raw encoded log entries.
        entries: &'a [u8],
    },
    /// `AppendEntries` response.
    AppendEntriesResp(AppendEntriesResp),
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    let b2 = *s.get(2).ok_or(Errno::Einval)?;
    let b3 = *s.get(3).ok_or(Errno::Einval)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_be_u64(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let s = buf.get(offset..end).ok_or(Errno::Einval)?;
    let b0 = *s.first().ok_or(Errno::Einval)?;
    let b1 = *s.get(1).ok_or(Errno::Einval)?;
    let b2 = *s.get(2).ok_or(Errno::Einval)?;
    let b3 = *s.get(3).ok_or(Errno::Einval)?;
    let b4 = *s.get(4).ok_or(Errno::Einval)?;
    let b5 = *s.get(5).ok_or(Errno::Einval)?;
    let b6 = *s.get(6).ok_or(Errno::Einval)?;
    let b7 = *s.get(7).ok_or(Errno::Einval)?;
    Ok(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

fn read_bool(buf: &[u8], offset: usize) -> Result<bool, Errno> {
    match *buf.get(offset).ok_or(Errno::Einval)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Errno::Einval),
    }
}

fn write_slice(out: &mut [u8], offset: usize, data: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(data.len()).ok_or(Errno::Enomem)?;
    out.get_mut(offset..end)
        .ok_or(Errno::Enomem)?
        .copy_from_slice(data);
    Ok(())
}

/// Encodes `msg` into `out` as `[RAFT_MAGIC: u32 BE][msg_type: u8][body_len: u32 BE][body]`.
///
/// Returns `Errno::Einval` on length overflow and `Errno::Enomem` if `out` is too short.
pub fn encode_msg(msg: &RaftMsg<'_>, out: &mut [u8]) -> Result<usize, Errno> {
    let (msg_type, body_len) = match msg {
        RaftMsg::RequestVote(_) => (RAFT_MSG_REQUEST_VOTE, RV_BODY_LEN),
        RaftMsg::RequestVoteResp(_) => (RAFT_MSG_REQUEST_VOTE_RESP, RVR_BODY_LEN),
        RaftMsg::AppendEntriesHeader { entries, .. } => {
            let len = AE_HDR_LEN.checked_add(entries.len()).ok_or(Errno::Einval)?;
            (RAFT_MSG_APPEND_ENTRIES, len)
        }
        RaftMsg::AppendEntriesResp(_) => (RAFT_MSG_APPEND_ENTRIES_RESP, AER_BODY_LEN),
    };

    let body_len_u32 = u32::try_from(body_len).map_err(|_| Errno::Einval)?;
    let total = FRAME_HDR_LEN.checked_add(body_len).ok_or(Errno::Einval)?;
    if out.len() < total {
        return Err(Errno::Enomem);
    }

    write_slice(out, 0, &RAFT_MAGIC.to_be_bytes())?;
    *out.get_mut(4).ok_or(Errno::Enomem)? = msg_type;
    write_slice(out, 5, &body_len_u32.to_be_bytes())?;

    match msg {
        RaftMsg::RequestVote(rv) => {
            write_slice(out, 9, &rv.term.to_be_bytes())?;
            write_slice(out, 17, &rv.candidate_id.to_be_bytes())?;
            write_slice(out, 25, &rv.last_log_index.to_be_bytes())?;
            write_slice(out, 33, &rv.last_log_term.to_be_bytes())?;
        }
        RaftMsg::RequestVoteResp(rvr) => {
            write_slice(out, 9, &rvr.term.to_be_bytes())?;
            *out.get_mut(17).ok_or(Errno::Enomem)? = u8::from(rvr.vote_granted);
        }
        RaftMsg::AppendEntriesHeader {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            leader_commit,
            entries,
        } => {
            write_slice(out, 9, &term.to_be_bytes())?;
            write_slice(out, 17, &leader_id.to_be_bytes())?;
            write_slice(out, 25, &prev_log_index.to_be_bytes())?;
            write_slice(out, 33, &prev_log_term.to_be_bytes())?;
            write_slice(out, 41, &leader_commit.to_be_bytes())?;
            write_slice(out, 49, entries)?;
        }
        RaftMsg::AppendEntriesResp(aer) => {
            write_slice(out, 9, &aer.term.to_be_bytes())?;
            *out.get_mut(17).ok_or(Errno::Enomem)? = u8::from(aer.success);
            write_slice(out, 18, &aer.match_index.to_be_bytes())?;
        }
    }

    Ok(total)
}

/// Parses a Raft consensus RPC frame from the front of `buf`.
///
/// Validates `RAFT_MAGIC`, message type, body length, boolean encodings (`0`/`1`),
/// and bounds using checked arithmetic. Returns `(msg, remainder)` borrowing from `buf`.
pub fn parse_msg(buf: &[u8]) -> Result<(RaftMsg<'_>, &[u8]), Errno> {
    if buf.len() < FRAME_HDR_LEN {
        return Err(Errno::Einval);
    }

    let magic = read_be_u32(buf, 0)?;
    if magic != RAFT_MAGIC {
        return Err(Errno::Einval);
    }

    let msg_type = *buf.get(4).ok_or(Errno::Einval)?;
    let body_len = read_be_u32(buf, 5)?;
    let body_len_usize = usize::try_from(body_len).map_err(|_| Errno::Einval)?;
    let frame_end = FRAME_HDR_LEN
        .checked_add(body_len_usize)
        .ok_or(Errno::Einval)?;
    if frame_end > buf.len() {
        return Err(Errno::Einval);
    }

    let body = buf.get(FRAME_HDR_LEN..frame_end).ok_or(Errno::Einval)?;
    let remainder = buf.get(frame_end..).ok_or(Errno::Einval)?;

    let msg = match msg_type {
        RAFT_MSG_REQUEST_VOTE => {
            if body.len() != RV_BODY_LEN {
                return Err(Errno::Einval);
            }
            RaftMsg::RequestVote(RequestVote {
                term: read_be_u64(body, 0)?,
                candidate_id: read_be_u64(body, 8)?,
                last_log_index: read_be_u64(body, 16)?,
                last_log_term: read_be_u64(body, 24)?,
            })
        }
        RAFT_MSG_REQUEST_VOTE_RESP => {
            if body.len() != RVR_BODY_LEN {
                return Err(Errno::Einval);
            }
            RaftMsg::RequestVoteResp(RequestVoteResp {
                term: read_be_u64(body, 0)?,
                vote_granted: read_bool(body, 8)?,
            })
        }
        RAFT_MSG_APPEND_ENTRIES => {
            if body.len() < AE_HDR_LEN {
                return Err(Errno::Einval);
            }
            let entries = body.get(AE_HDR_LEN..).ok_or(Errno::Einval)?;
            RaftMsg::AppendEntriesHeader {
                term: read_be_u64(body, 0)?,
                leader_id: read_be_u64(body, 8)?,
                prev_log_index: read_be_u64(body, 16)?,
                prev_log_term: read_be_u64(body, 24)?,
                leader_commit: read_be_u64(body, 32)?,
                entries,
            }
        }
        RAFT_MSG_APPEND_ENTRIES_RESP => {
            if body.len() != AER_BODY_LEN {
                return Err(Errno::Einval);
            }
            RaftMsg::AppendEntriesResp(AppendEntriesResp {
                term: read_be_u64(body, 0)?,
                success: read_bool(body, 8)?,
                match_index: read_be_u64(body, 9)?,
            })
        }
        _ => return Err(Errno::Einval),
    };

    Ok((msg, remainder))
}
