//! Deterministic, zero-allocation VirtIO Crypto control header codec and session table model.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` implementations of:
//! - 12-byte little-endian [`VirtioCryptoOpCtrlReqHeader`] (`opcode`, `algo`, `flag`) with
//!   standard VirtIO Crypto opcode and status constants.
//! - Fixed-capacity [`CryptoSessionTable`] tracking active session IDs, algorithm identifiers,
//!   validated key lengths (`16`/`24`/`32` bytes), and create/lookup/destroy semantics.
//! - Deterministic [`CryptoSessionTable::hash_state`] hashing via [`DeterministicHasher`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Exact wire size of `struct virtio_crypto_op_ctrl_req` header in bytes.
pub const VIRTIO_CRYPTO_CTRL_HDR_LEN: usize = 12;

/// VirtIO Crypto opcode: create cipher session.
pub const CIPHER_CREATE_SESSION: u32 = 0x0201;
/// VirtIO Crypto opcode: destroy cipher session.
pub const CIPHER_DESTROY_SESSION: u32 = 0x0202;
/// VirtIO Crypto opcode: create hash session.
pub const HASH_CREATE_SESSION: u32 = 0x0401;

/// VirtIO Crypto status: OK.
pub const OK: u8 = 0;
/// VirtIO Crypto status: generic error.
pub const ERR: u8 = 1;
/// VirtIO Crypto status: malformed message.
pub const BADMSG: u8 = 2;
/// VirtIO Crypto status: unsupported operation/algorithm.
pub const NOTSUPP: u8 = 3;
/// VirtIO Crypto status: invalid session ID.
pub const INVSESS: u8 = 4;

/// Default maximum number of active crypto sessions.
pub const DEFAULT_MAX_SESSIONS: usize = 32;

/// VirtIO Crypto response status code.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CryptoStatus {
    Ok = OK,
    Err = ERR,
    BadMsg = BADMSG,
    NotSupp = NOTSUPP,
    InvSess = INVSESS,
}

impl CryptoStatus {
    /// Decodes a raw VirtIO Crypto status byte, rejecting unknown values with [`Errno::Einval`].
    pub const fn from_raw(raw: u8) -> Result<Self, Errno> {
        match raw {
            OK => Ok(Self::Ok),
            ERR => Ok(Self::Err),
            BADMSG => Ok(Self::BadMsg),
            NOTSUPP => Ok(Self::NotSupp),
            INVSESS => Ok(Self::InvSess),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes this status as its raw wire byte.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        self as u8
    }
}

/// 12-byte little-endian VirtIO Crypto control request header.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtioCryptoOpCtrlReqHeader {
    pub opcode: u32,
    pub algo: u32,
    pub flag: u32,
}

impl VirtioCryptoOpCtrlReqHeader {
    /// Validates that `opcode` is a supported VirtIO Crypto control opcode.
    pub const fn validate_opcode(opcode: u32) -> Result<(), Errno> {
        match opcode {
            CIPHER_CREATE_SESSION | CIPHER_DESTROY_SESSION | HASH_CREATE_SESSION => Ok(()),
            _ => Err(Errno::Einval),
        }
    }

    /// Encodes this header in little-endian wire format into the first 12 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        Self::validate_opcode(self.opcode)?;
        let dst = out.get_mut(..VIRTIO_CRYPTO_CTRL_HDR_LEN).ok_or(Errno::Einval)?;
        write_u32_le(dst, 0x00, self.opcode)?;
        write_u32_le(dst, 0x04, self.algo)?;
        write_u32_le(dst, 0x08, self.flag)?;
        Ok(VIRTIO_CRYPTO_CTRL_HDR_LEN)
    }

    /// Decodes a 12-byte little-endian VirtIO Crypto control request header from `raw`.
    ///
    /// Rejects short buffers or unknown opcodes with [`Errno::Einval`].
    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        let src = raw.get(..VIRTIO_CRYPTO_CTRL_HDR_LEN).ok_or(Errno::Einval)?;
        let opcode = read_u32_le(src, 0x00)?;
        Self::validate_opcode(opcode)?;
        Ok(Self {
            opcode,
            algo: read_u32_le(src, 0x04)?,
            flag: read_u32_le(src, 0x08)?,
        })
    }

    /// Hashes all header fields deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.opcode);
        hasher.write_u32(self.algo);
        hasher.write_u32(self.flag);
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this header.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

/// Active VirtIO Crypto session metadata entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct CryptoSession {
    pub id: u64,
    pub algo: u32,
    pub key_len: u32,
}

/// Fixed-capacity, deterministic table tracking active VirtIO Crypto sessions.
#[derive(Debug)]
pub struct CryptoSessionTable<const MAX_SESSIONS: usize = DEFAULT_MAX_SESSIONS> {
    slots: [Option<CryptoSession>; MAX_SESSIONS],
    next_id: u64,
    len: usize,
}

impl<const MAX_SESSIONS: usize> Default for CryptoSessionTable<MAX_SESSIONS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SESSIONS: usize> CryptoSessionTable<MAX_SESSIONS> {
    /// Creates an empty crypto session table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_SESSIONS],
            next_id: 1,
            len: 0,
        }
    }

    /// Number of currently active sessions.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no sessions are active.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Creates a new session with algorithm identifier `algo` and key length `key_len`.
    ///
    /// Only `16`, `24`, or `32`-byte keys are accepted; other lengths return [`Errno::Einval`].
    /// Returns [`Errno::Enospc`] when the table is full.
    pub fn create_session(&mut self, algo: u32, key_len: u32) -> Result<u64, Errno> {
        if !matches!(key_len, 16 | 24 | 32) {
            return Err(Errno::Einval);
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                let id = self.next_id;
                self.next_id = self.next_id.saturating_add(1);
                *slot = Some(CryptoSession { id, algo, key_len });
                self.len = self.len.saturating_add(1);
                return Ok(id);
            }
        }
        Err(Errno::Enospc)
    }

    /// Looks up an active session by ID.
    #[must_use]
    pub fn get_session(&self, id: u64) -> Option<&CryptoSession> {
        self.slots.iter().flatten().find(|s| s.id == id)
    }

    /// Destroys an active session by ID, returning [`Errno::Enoent`] if not found.
    pub fn destroy_session(&mut self, id: u64) -> Result<(), Errno> {
        for slot in &mut self.slots {
            if let Some(session) = slot
                && session.id == id
            {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Hashes all active sessions deterministically in ascending `id` order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let mut sorted: [Option<CryptoSession>; MAX_SESSIONS] = [None; MAX_SESSIONS];
        let mut count: usize = 0;
        for s in self.slots.iter().flatten() {
            if let Some(slot) = sorted.get_mut(count) {
                *slot = Some(*s);
                count = count.saturating_add(1);
            }
        }

        let mut i: usize = 1;
        while i < count {
            let mut j = i;
            while j > 0 {
                let prev = j.saturating_sub(1);
                let swap = match (sorted.get(prev), sorted.get(j)) {
                    (Some(Some(a)), Some(Some(b))) => a.id > b.id,
                    _ => false,
                };
                if swap {
                    sorted.swap(prev, j);
                    j = prev;
                } else {
                    break;
                }
            }
            i = i.saturating_add(1);
        }

        hasher.write_u64(self.next_id);
        hasher.write_u64(count as u64);
        for s in sorted.iter().flatten() {
            hasher.write_u64(s.id);
            hasher.write_u32(s.algo);
            hasher.write_u32(s.key_len);
        }
    }

    /// Convenience helper returning the FNV-1a 64-bit hash of this session table.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let s = buf.get(off..end).ok_or(Errno::Einval)?;
    Ok(u32::from_le_bytes([
        *s.first().ok_or(Errno::Einval)?,
        *s.get(1).ok_or(Errno::Einval)?,
        *s.get(2).ok_or(Errno::Einval)?,
        *s.get(3).ok_or(Errno::Einval)?,
    ]))
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) -> Result<(), Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let dst = buf.get_mut(off..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}
