//! Deterministic Ring-A `signalfd4(2)` subsystem for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - [`SignalfdSiginfo`]: fixed 128-byte Linux `struct signalfd_siginfo` ABI record
//!   with little-endian encoding and decoding.
//! - [`SignalfdFlags`] and [`SignalMask`]: validated `SFD_NONBLOCK` / `SFD_CLOEXEC`
//!   flags and 64-bit `sigset_t` signal mask (`1..=64`).
//! - [`Signalfd`]: bounded pending-signal ring buffer with mask filtering, overflow
//!   accounting, full-record `read_into` (`EINVAL` on undersized buffer, `EAGAIN`
//!   when empty), and deterministic state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid, Uid};

pub mod semantics;
pub use semantics::{SIGKILL, SIGRTMIN, SIGSTOP, UNCATCHABLE_MASK_BITS};

/// Fixed Linux ABI size of `struct signalfd_siginfo` in bytes.
pub const SIGNALFD_SIGINFO_SIZE: usize = 128;

/// Default bounded pending-signal queue capacity for [`Signalfd`].
pub const DEFAULT_SIGNAL_QUEUE_CAP: usize = 16;

/// Maximum Linux signal number representable in a 64-bit [`SignalMask`].
pub const MAX_SIGNO: u32 = 64;

/// Linux `SFD_NONBLOCK` flag (`O_NONBLOCK` on x86_64/asm-generic).
pub const SFD_NONBLOCK: u32 = 0x0000_0800;
/// Linux `SFD_CLOEXEC` flag (`O_CLOEXEC` on x86_64/asm-generic).
pub const SFD_CLOEXEC: u32 = 0x0008_0000;
const SFD_VALID_FLAGS: u32 = SFD_NONBLOCK | SFD_CLOEXEC;

/// Linux `POLLIN` readiness bit.
pub const POLLIN: u32 = 0x0001;

/// Helper to read a little-endian `u16` from `buf` at `offset` without indexing/slicing panics.
fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

/// Helper to read a little-endian `u32` from `buf` at `offset` without indexing/slicing panics.
fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

/// Helper to read a little-endian `i32` from `buf` at `offset` without indexing/slicing panics.
fn read_i32_le(buf: &[u8], offset: usize) -> Result<i32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(i32::from_le_bytes(arr))
}

/// Helper to read a little-endian `u64` from `buf` at `offset` without indexing/slicing panics.
fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

/// Helper to write `bytes` into `out` at `offset` without indexing/slicing panics.
fn write_bytes_at(out: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(bytes.len()).ok_or(Errno::Einval)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(bytes);
    Ok(())
}

/// Decoded `signalfd4(2)` flags (`SFD_NONBLOCK` | `SFD_CLOEXEC`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SignalfdFlags(u32);

impl SignalfdFlags {
    /// Decodes raw `SFD_*` flags, rejecting any unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !SFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & SFD_NONBLOCK) != 0
    }

    #[must_use]
    pub const fn is_cloexec(self) -> bool {
        (self.0 & SFD_CLOEXEC) != 0
    }
}

/// 64-bit signal set mask matching Linux `sigset_t` for signals `1..=64`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SignalMask(u64);

impl SignalMask {
    pub const EMPTY: Self = Self(0);

    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the bit for signal number `signo` (`1..=64`), or `None` if out of range.
    const fn sig_bit(signo: u32) -> Option<u64> {
        if signo == 0 || signo > MAX_SIGNO {
            return None;
        }
        let shift = match signo.checked_sub(1) {
            Some(s) => s,
            None => return None,
        };
        Some(1u64 << shift)
    }

    /// Adds `signo` (`1..=64`) to this mask.
    pub const fn insert(&mut self, signo: u32) -> Result<(), Errno> {
        match Self::sig_bit(signo) {
            Some(bit) => {
                self.0 |= bit;
                Ok(())
            }
            None => Err(Errno::Einval),
        }
    }

    /// Removes `signo` (`1..=64`) from this mask.
    pub const fn remove(&mut self, signo: u32) -> Result<(), Errno> {
        match Self::sig_bit(signo) {
            Some(bit) => {
                self.0 &= !bit;
                Ok(())
            }
            None => Err(Errno::Einval),
        }
    }

    /// Returns `true` if `signo` is valid and present in this mask.
    #[must_use]
    pub const fn contains(self, signo: u32) -> bool {
        match Self::sig_bit(signo) {
            Some(bit) => (self.0 & bit) != 0,
            None => false,
        }
    }

    /// Returns the bitwise union of two signal masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Fixed 128-byte Linux ABI `struct signalfd_siginfo` (`include/uapi/linux/signalfd.h`).
///
/// Field offsets match the Linux UAPI layout on little-endian architectures:
/// - `0..4`: `ssi_signo` (`u32`)
/// - `4..8`: `ssi_errno` (`i32`)
/// - `8..12`: `ssi_code` (`i32`)
/// - `12..16`: `ssi_pid` (`u32`)
/// - `16..20`: `ssi_uid` (`u32`)
/// - `20..24`: `ssi_fd` (`i32`)
/// - `24..28`: `ssi_tid` (`u32`)
/// - `28..32`: `ssi_band` (`u32`)
/// - `32..36`: `ssi_overrun` (`u32`)
/// - `36..40`: `ssi_trapno` (`u32`)
/// - `40..44`: `ssi_status` (`i32`)
/// - `44..48`: `ssi_int` (`i32`)
/// - `48..56`: `ssi_ptr` (`u64`)
/// - `56..64`: `ssi_utime` (`u64`)
/// - `64..72`: `ssi_stime` (`u64`)
/// - `72..80`: `ssi_addr` (`u64`)
/// - `80..82`: `ssi_addr_lsb` (`u16`)
/// - `82..84`: `pad2` (`u16`)
/// - `84..88`: `ssi_syscall` (`i32`)
/// - `88..96`: `ssi_call_addr` (`u64`)
/// - `96..100`: `ssi_arch` (`u32`)
/// - `100..128`: trailing zero padding (28 bytes)
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub ssi_addr_lsb: u16,
    pub ssi_syscall: i32,
    pub ssi_call_addr: u64,
    pub ssi_arch: u32,
}

impl SignalfdSiginfo {
    /// Creates a minimal zero-initialized record for `signo`, sender `pid`, and `uid`.
    #[must_use]
    pub const fn new(signo: u32, pid: Pid, uid: Uid) -> Self {
        Self {
            ssi_signo: signo,
            ssi_errno: 0,
            ssi_code: 0,
            ssi_pid: pid.0,
            ssi_uid: uid.0,
            ssi_fd: 0,
            ssi_tid: 0,
            ssi_band: 0,
            ssi_overrun: 0,
            ssi_trapno: 0,
            ssi_status: 0,
            ssi_int: 0,
            ssi_ptr: 0,
            ssi_utime: 0,
            ssi_stime: 0,
            ssi_addr: 0,
            ssi_addr_lsb: 0,
            ssi_syscall: 0,
            ssi_call_addr: 0,
            ssi_arch: 0,
        }
    }

    /// Encodes this record as exactly 128 little-endian bytes.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; SIGNALFD_SIGINFO_SIZE] {
        let mut buf = [0u8; SIGNALFD_SIGINFO_SIZE];
        let _ = self.encode_le(&mut buf);
        buf
    }

    /// Encodes this record into the first 128 bytes of `out` in little-endian layout.
    ///
    /// Returns [`Errno::Einval`] if `out.len() < SIGNALFD_SIGINFO_SIZE`.
    pub fn encode_le(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(Errno::Einval);
        }
        let target = out.get_mut(0..SIGNALFD_SIGINFO_SIZE).ok_or(Errno::Einval)?;
        target.fill(0);

        write_bytes_at(target, 0, &self.ssi_signo.to_le_bytes())?;
        write_bytes_at(target, 4, &self.ssi_errno.to_le_bytes())?;
        write_bytes_at(target, 8, &self.ssi_code.to_le_bytes())?;
        write_bytes_at(target, 12, &self.ssi_pid.to_le_bytes())?;
        write_bytes_at(target, 16, &self.ssi_uid.to_le_bytes())?;
        write_bytes_at(target, 20, &self.ssi_fd.to_le_bytes())?;
        write_bytes_at(target, 24, &self.ssi_tid.to_le_bytes())?;
        write_bytes_at(target, 28, &self.ssi_band.to_le_bytes())?;
        write_bytes_at(target, 32, &self.ssi_overrun.to_le_bytes())?;
        write_bytes_at(target, 36, &self.ssi_trapno.to_le_bytes())?;
        write_bytes_at(target, 40, &self.ssi_status.to_le_bytes())?;
        write_bytes_at(target, 44, &self.ssi_int.to_le_bytes())?;
        write_bytes_at(target, 48, &self.ssi_ptr.to_le_bytes())?;
        write_bytes_at(target, 56, &self.ssi_utime.to_le_bytes())?;
        write_bytes_at(target, 64, &self.ssi_stime.to_le_bytes())?;
        write_bytes_at(target, 72, &self.ssi_addr.to_le_bytes())?;
        write_bytes_at(target, 80, &self.ssi_addr_lsb.to_le_bytes())?;
        // bytes 82..84 are __pad2 (already zeroed)
        write_bytes_at(target, 84, &self.ssi_syscall.to_le_bytes())?;
        write_bytes_at(target, 88, &self.ssi_call_addr.to_le_bytes())?;
        write_bytes_at(target, 96, &self.ssi_arch.to_le_bytes())?;
        // bytes 100..128 are __pad (already zeroed)

        Ok(SIGNALFD_SIGINFO_SIZE)
    }

    /// Decodes a 128-byte little-endian `struct signalfd_siginfo` from `src`.
    ///
    /// Returns [`Errno::Einval`] if `src.len() < SIGNALFD_SIGINFO_SIZE`.
    pub fn decode_le(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            ssi_signo: read_u32_le(src, 0)?,
            ssi_errno: read_i32_le(src, 4)?,
            ssi_code: read_i32_le(src, 8)?,
            ssi_pid: read_u32_le(src, 12)?,
            ssi_uid: read_u32_le(src, 16)?,
            ssi_fd: read_i32_le(src, 20)?,
            ssi_tid: read_u32_le(src, 24)?,
            ssi_band: read_u32_le(src, 28)?,
            ssi_overrun: read_u32_le(src, 32)?,
            ssi_trapno: read_u32_le(src, 36)?,
            ssi_status: read_i32_le(src, 40)?,
            ssi_int: read_i32_le(src, 44)?,
            ssi_ptr: read_u64_le(src, 48)?,
            ssi_utime: read_u64_le(src, 56)?,
            ssi_stime: read_u64_le(src, 64)?,
            ssi_addr: read_u64_le(src, 72)?,
            ssi_addr_lsb: read_u16_le(src, 80)?,
            ssi_syscall: read_i32_le(src, 84)?,
            ssi_call_addr: read_u64_le(src, 88)?,
            ssi_arch: read_u32_le(src, 96)?,
        })
    }

    /// Feeds the canonical 128-byte representation into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let bytes = self.to_le_bytes();
        hasher.write_bytes(&bytes);
    }
}

/// Deterministic `signalfd4` descriptor backed by a fixed-capacity ring buffer.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Signalfd<const MAX_PENDING: usize = DEFAULT_SIGNAL_QUEUE_CAP> {
    mask: SignalMask,
    flags: SignalfdFlags,
    queue: [Option<SignalfdSiginfo>; MAX_PENDING],
    head: usize,
    len: usize,
    dropped_count: u64,
}

impl<const MAX_PENDING: usize> Signalfd<MAX_PENDING> {
    /// Creates a new `signalfd` filtering for signals in `mask`.
    #[must_use]
    pub const fn new(mask: SignalMask, flags: SignalfdFlags) -> Self {
        Self {
            mask,
            flags,
            queue: [None; MAX_PENDING],
            head: 0,
            len: 0,
            dropped_count: 0,
        }
    }

    /// Creates a new `signalfd` from raw `SFD_*` flags.
    pub const fn from_raw_flags(mask: SignalMask, raw_flags: u32) -> Result<Self, Errno> {
        match SignalfdFlags::from_raw(raw_flags) {
            Ok(flags) => Ok(Self::new(mask, flags)),
            Err(e) => Err(e),
        }
    }

    #[must_use]
    pub const fn mask(&self) -> SignalMask {
        self.mask
    }

    #[must_use]
    pub const fn flags(&self) -> SignalfdFlags {
        self.flags
    }

    #[must_use]
    pub const fn pending_len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_PENDING
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Updates the signal mask and creation flags, matching `signalfd4(fd, &mask, flags)`.
    ///
    /// Rejects unknown flag bits with [`Errno::Einval`] without modifying state.
    pub const fn update_mask(&mut self, mask: SignalMask, raw_flags: u32) -> Result<(), Errno> {
        match SignalfdFlags::from_raw(raw_flags) {
            Ok(flags) => {
                self.mask = mask;
                self.flags = flags;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Replaces only the signal mask.
    pub const fn set_mask(&mut self, mask: SignalMask) {
        self.mask = mask;
    }

    /// Enqueues a signal record if `info.ssi_signo` is selected by `self.mask`.
    ///
    /// - Returns `Err(Errno::Einval)` if `info.ssi_signo` is outside `1..=64`.
    /// - Returns `Ok(false)` if the signal is not selected by the current mask.
    /// - Returns `Err(Errno::Eagain)` (incrementing `dropped_count`) when the queue is full.
    pub fn enqueue(&mut self, info: SignalfdSiginfo) -> Result<bool, Errno> {
        if info.ssi_signo == 0 || info.ssi_signo > MAX_SIGNO {
            return Err(Errno::Einval);
        }
        if !self.mask.contains(info.ssi_signo) {
            return Ok(false);
        }
        if MAX_PENDING == 0 || self.len >= MAX_PENDING {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return Err(Errno::Eagain);
        }
        let tail = self
            .head
            .checked_add(self.len)
            .and_then(|s| s.checked_rem(MAX_PENDING))
            .ok_or(Errno::Eoverflow)?;
        let slot = self.queue.get_mut(tail).ok_or(Errno::Eoverflow)?;
        *slot = Some(info);
        self.len = self.len.saturating_add(1);
        Ok(true)
    }

    /// Pops the oldest pending signal record, or returns [`Errno::Eagain`] if empty.
    pub fn read_one(&mut self) -> Result<SignalfdSiginfo, Errno> {
        if self.len == 0 || MAX_PENDING == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.queue.get_mut(self.head).ok_or(Errno::Eoverflow)?;
        let info = slot.take().ok_or(Errno::Eagain)?;
        self.head = self
            .head
            .checked_add(1)
            .and_then(|h| h.checked_rem(MAX_PENDING))
            .ok_or(Errno::Eoverflow)?;
        self.len = self.len.saturating_sub(1);
        Ok(info)
    }

    /// Reads as many full 128-byte [`SignalfdSiginfo`] records as fit in `buf`.
    ///
    /// - Returns [`Errno::Einval`] if `buf.len() < SIGNALFD_SIGINFO_SIZE` (matching Linux).
    /// - Returns [`Errno::Eagain`] if the pending queue is empty.
    /// - Returns the total number of bytes written (`count * 128`).
    pub fn read_into(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(Errno::Einval);
        }
        if self.len == 0 {
            return Err(Errno::Eagain);
        }
        let max_records = buf
            .len()
            .checked_div(SIGNALFD_SIGINFO_SIZE)
            .ok_or(Errno::Einval)?;
        let count = if max_records < self.len {
            max_records
        } else {
            self.len
        };

        let mut written: usize = 0;
        for _ in 0..count {
            let info = self.read_one()?;
            let end = written
                .checked_add(SIGNALFD_SIGINFO_SIZE)
                .ok_or(Errno::Eoverflow)?;
            let slice = buf.get_mut(written..end).ok_or(Errno::Eoverflow)?;
            info.encode_le(slice)?;
            written = end;
        }
        Ok(written)
    }

    /// Returns the oldest pending signal record without consuming it.
    #[must_use]
    pub fn peek(&self) -> Option<&SignalfdSiginfo> {
        if self.len == 0 {
            return None;
        }
        self.queue.get(self.head)?.as_ref()
    }

    /// Returns readiness bits (`POLLIN` when at least one pending signal is queued).
    #[must_use]
    pub const fn poll_events(&self) -> u32 {
        if self.len > 0 { POLLIN } else { 0 }
    }

    /// Checks all internal invariants of this `signalfd`.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if (self.flags.bits() & !SFD_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if self.len > MAX_PENDING {
            return Err(Errno::Eoverflow);
        }
        if MAX_PENDING == 0 {
            if self.head != 0 || self.len != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if self.head >= MAX_PENDING {
            return Err(Errno::Einval);
        }
        let mut active: usize = 0;
        for info in self.queue.iter().flatten() {
            if info.ssi_signo == 0 || info.ssi_signo > MAX_SIGNO {
                return Err(Errno::Einval);
            }
            active = active.saturating_add(1);
        }
        if active != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical state into a [`DeterministicHasher`].
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.mask.bits());
        hasher.write_u32(self.flags.bits());
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.dropped_count);
        if MAX_PENDING == 0 {
            return;
        }
        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(MAX_PENDING));
            if let Some(i) = idx
                && let Some(Some(info)) = self.queue.get(i)
            {
                info.hash_state(hasher);
            }
        }
    }

    /// Returns a deterministic 64-bit digest of the complete canonical state.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.hash_state(&mut hasher);
        hasher.finish()
    }
}
