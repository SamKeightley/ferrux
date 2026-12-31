//! Deterministic, zero-allocation VirtIO-FS / FUSE protocol header codec and tag
//! validator for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]` implementation of:
//! - 40-byte little-endian [`FuseInHeader`] (`len`, `opcode`, `unique`, `nodeid`,
//!   `uid`, `gid`, `pid`, `total_extlen`, `padding`)
//! - 16-byte little-endian [`FuseOutHeader`] (`len`, `error`, `unique`)
//! - Standard FUSE opcodes ([`FuseOpcode`] and `FUSE_*` constants)
//! - Strict length, extension-length, and error-range (`error <= 0`) validation
//! - VirtIO-FS mount tag validator ([`validate_tag`])
//! - Deterministic `hash_state` helpers for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::str;
use ferrux_types::{DeterministicHasher, Errno};

/// Encoded byte length of [`FuseInHeader`].
pub const FUSE_IN_HEADER_SIZE: usize = 40;
/// Encoded byte length of [`FuseOutHeader`].
pub const FUSE_OUT_HEADER_SIZE: usize = 16;
/// Maximum byte length of a VirtIO-FS mount tag (`struct virtio_fs_config.tag`).
pub const VIRTIO_FS_MAX_TAG_LEN: usize = 36;

/// Standard FUSE opcode: look up a directory entry by name and get its attributes.
pub const FUSE_LOOKUP: u32 = 1;
/// Standard FUSE opcode: forget about an inode.
pub const FUSE_FORGET: u32 = 2;
/// Standard FUSE opcode: get file attributes.
pub const FUSE_GETATTR: u32 = 3;
/// Standard FUSE opcode: set file attributes.
pub const FUSE_SETATTR: u32 = 4;
/// Standard FUSE opcode: open a file.
pub const FUSE_OPEN: u32 = 14;
/// Standard FUSE opcode: read data from an open file.
pub const FUSE_READ: u32 = 15;
/// Standard FUSE opcode: write data to an open file.
pub const FUSE_WRITE: u32 = 16;
/// Standard FUSE opcode: release an open file.
pub const FUSE_RELEASE: u32 = 18;
/// Standard FUSE opcode: synchronize file contents.
pub const FUSE_FSYNC: u32 = 20;
/// Standard FUSE opcode: initialize FUSE session.
pub const FUSE_INIT: u32 = 26;
/// Standard FUSE opcode: clean up filesystem.
pub const FUSE_DESTROY: u32 = 38;

/// Typed representation of the supported standard FUSE opcodes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FuseOpcode {
    Lookup = FUSE_LOOKUP,
    Forget = FUSE_FORGET,
    GetAttr = FUSE_GETATTR,
    SetAttr = FUSE_SETATTR,
    Open = FUSE_OPEN,
    Read = FUSE_READ,
    Write = FUSE_WRITE,
    Release = FUSE_RELEASE,
    Fsync = FUSE_FSYNC,
    Init = FUSE_INIT,
    Destroy = FUSE_DESTROY,
}

impl FuseOpcode {
    /// Converts a raw `u32` opcode into a [`FuseOpcode`], or `Err(Errno::Einval)` if unknown.
    pub const fn from_u32(raw: u32) -> Result<Self, Errno> {
        match raw {
            FUSE_LOOKUP => Ok(Self::Lookup),
            FUSE_FORGET => Ok(Self::Forget),
            FUSE_GETATTR => Ok(Self::GetAttr),
            FUSE_SETATTR => Ok(Self::SetAttr),
            FUSE_OPEN => Ok(Self::Open),
            FUSE_READ => Ok(Self::Read),
            FUSE_WRITE => Ok(Self::Write),
            FUSE_RELEASE => Ok(Self::Release),
            FUSE_FSYNC => Ok(Self::Fsync),
            FUSE_INIT => Ok(Self::Init),
            FUSE_DESTROY => Ok(Self::Destroy),
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the raw `u32` opcode value.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// 40-byte little-endian FUSE request header (`struct fuse_in_header`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}

impl FuseInHeader {
    /// Validates `len >= FUSE_IN_HEADER_SIZE` and that `total_extlen` fits inside `len`.
    pub const fn validate(&self) -> Result<(), Errno> {
        let len_usize = self.len as usize;
        if len_usize < FUSE_IN_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        let min_with_ext = match FUSE_IN_HEADER_SIZE.checked_add(self.total_extlen as usize) {
            Some(v) => v,
            None => return Err(Errno::Einval),
        };
        if min_with_ext > len_usize {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the header as 40 little-endian bytes without validation.
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; FUSE_IN_HEADER_SIZE] {
        let len = self.len.to_le_bytes();
        let op = self.opcode.to_le_bytes();
        let uniq = self.unique.to_le_bytes();
        let node = self.nodeid.to_le_bytes();
        let uid = self.uid.to_le_bytes();
        let gid = self.gid.to_le_bytes();
        let pid = self.pid.to_le_bytes();
        let ext = self.total_extlen.to_le_bytes();
        let pad = self.padding.to_le_bytes();
        [
            len[0], len[1], len[2], len[3], op[0], op[1], op[2], op[3], uniq[0], uniq[1], uniq[2],
            uniq[3], uniq[4], uniq[5], uniq[6], uniq[7], node[0], node[1], node[2], node[3],
            node[4], node[5], node[6], node[7], uid[0], uid[1], uid[2], uid[3], gid[0], gid[1],
            gid[2], gid[3], pid[0], pid[1], pid[2], pid[3], ext[0], ext[1], pad[0], pad[1],
        ]
    }

    /// Decodes and validates a 40-byte little-endian request header from `bytes`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, Errno> {
        let (head, _) = bytes
            .split_first_chunk::<FUSE_IN_HEADER_SIZE>()
            .ok_or(Errno::Einval)?;
        let (len_b, rest) = head.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (op_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (uniq_b, rest) = rest.split_first_chunk::<8>().ok_or(Errno::Einval)?;
        let (node_b, rest) = rest.split_first_chunk::<8>().ok_or(Errno::Einval)?;
        let (uid_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (gid_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (pid_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (ext_b, rest) = rest.split_first_chunk::<2>().ok_or(Errno::Einval)?;
        let (pad_b, _) = rest.split_first_chunk::<2>().ok_or(Errno::Einval)?;

        let hdr = Self {
            len: u32::from_le_bytes(*len_b),
            opcode: u32::from_le_bytes(*op_b),
            unique: u64::from_le_bytes(*uniq_b),
            nodeid: u64::from_le_bytes(*node_b),
            uid: u32::from_le_bytes(*uid_b),
            gid: u32::from_le_bytes(*gid_b),
            pid: u32::from_le_bytes(*pid_b),
            total_extlen: u16::from_le_bytes(*ext_b),
            padding: u16::from_le_bytes(*pad_b),
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Decodes a complete FUSE request frame, requiring `hdr.len as usize == frame.len()`.
    pub fn decode_frame(frame: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::from_le_bytes(frame)?;
        if hdr.len as usize != frame.len() {
            return Err(Errno::Einval);
        }
        let payload = frame.get(FUSE_IN_HEADER_SIZE..).ok_or(Errno::Einval)?;
        Ok((hdr, payload))
    }

    /// Computes a deterministic 64-bit hash of all header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&self.to_le_bytes());
        h.finish()
    }
}

/// 16-byte little-endian FUSE response header (`struct fuse_out_header`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct FuseOutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

impl FuseOutHeader {
    /// Validates `len >= FUSE_OUT_HEADER_SIZE` and `error <= 0`.
    pub const fn validate(&self) -> Result<(), Errno> {
        if (self.len as usize) < FUSE_OUT_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        if self.error > 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Encodes the header as 16 little-endian bytes without validation.
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; FUSE_OUT_HEADER_SIZE] {
        let len = self.len.to_le_bytes();
        let err = self.error.to_le_bytes();
        let uniq = self.unique.to_le_bytes();
        [
            len[0], len[1], len[2], len[3], err[0], err[1], err[2], err[3], uniq[0], uniq[1],
            uniq[2], uniq[3], uniq[4], uniq[5], uniq[6], uniq[7],
        ]
    }

    /// Decodes and validates a 16-byte little-endian response header from `bytes`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, Errno> {
        let (head, _) = bytes
            .split_first_chunk::<FUSE_OUT_HEADER_SIZE>()
            .ok_or(Errno::Einval)?;
        let (len_b, rest) = head.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (err_b, rest) = rest.split_first_chunk::<4>().ok_or(Errno::Einval)?;
        let (uniq_b, _) = rest.split_first_chunk::<8>().ok_or(Errno::Einval)?;

        let hdr = Self {
            len: u32::from_le_bytes(*len_b),
            error: i32::from_le_bytes(*err_b),
            unique: u64::from_le_bytes(*uniq_b),
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Decodes a complete FUSE response frame, requiring `hdr.len as usize == frame.len()`.
    pub fn decode_frame(frame: &[u8]) -> Result<(Self, &[u8]), Errno> {
        let hdr = Self::from_le_bytes(frame)?;
        if hdr.len as usize != frame.len() {
            return Err(Errno::Einval);
        }
        let payload = frame.get(FUSE_OUT_HEADER_SIZE..).ok_or(Errno::Einval)?;
        Ok((hdr, payload))
    }

    /// Computes a deterministic 64-bit hash of all header fields.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_bytes(&self.to_le_bytes());
        h.finish()
    }
}

/// Validates a VirtIO-FS mount tag: non-empty, at most [`VIRTIO_FS_MAX_TAG_LEN`] bytes,
/// valid UTF-8, and containing no NUL bytes.
pub fn validate_tag(tag: &[u8]) -> Result<&str, Errno> {
    if tag.is_empty() || tag.len() > VIRTIO_FS_MAX_TAG_LEN {
        return Err(Errno::Einval);
    }
    if tag.contains(&0) {
        return Err(Errno::Einval);
    }
    str::from_utf8(tag).map_err(|_| Errno::Einval)
}

/// Computes a deterministic 64-bit hash across a request/response header pair and tag.
#[must_use]
pub fn hash_state(in_hdr: &FuseInHeader, out_hdr: &FuseOutHeader, tag: &[u8]) -> u64 {
    let mut h = DeterministicHasher::new();
    h.write_bytes(&in_hdr.to_le_bytes());
    h.write_bytes(&out_hdr.to_le_bytes());
    h.write_u64(tag.len() as u64);
    h.write_bytes(tag);
    h.finish()
}
