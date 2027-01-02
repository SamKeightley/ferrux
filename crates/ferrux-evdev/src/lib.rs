//! Deterministic, zero-allocation Linux input subsystem (`evdev`) event crate.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - [`InputEvent`]: fixed 24-byte little-endian Linux `struct input_event` ABI record
//!   (`tv_sec`, `tv_usec`, `ev_type`, `code`, `value`) with `EV_*` and `SYN_*` constants.
//! - [`EvdevQueue`]: fixed-capacity FIFO ring buffer that resets cleanly and emits
//!   `SYN_DROPPED` on overrun, with non-blocking `read_event` (`EAGAIN` when empty).
//! - Canonical [`DeterministicHasher`] state hashing via [`EvdevQueue::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Fixed Linux ABI size of 64-bit `struct input_event` in bytes.
pub const INPUT_EVENT_SIZE: usize = 24;

/// Default bounded event queue capacity for [`EvdevQueue`].
pub const DEFAULT_QUEUE_CAP: usize = 64;

/// Linux `EV_SYN`: synchronization event marker.
pub const EV_SYN: u16 = 0x00;
/// Linux `EV_KEY`: key/button state change.
pub const EV_KEY: u16 = 0x01;
/// Linux `EV_REL`: relative axis movement.
pub const EV_REL: u16 = 0x02;
/// Linux `EV_ABS`: absolute axis value.
pub const EV_ABS: u16 = 0x03;

/// Linux `SYN_REPORT`: marks end of a logical input event packet.
pub const SYN_REPORT: u16 = 0;
/// Linux `SYN_DROPPED`: signals ring-buffer overrun and dropped events.
pub const SYN_DROPPED: u16 = 3;

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Result<i32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(i32::from_le_bytes(arr))
}

fn read_i64_le(buf: &[u8], offset: usize) -> Result<i64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let slice = buf.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(i64::from_le_bytes(arr))
}

fn write_bytes_at(out: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(bytes.len()).ok_or(Errno::Einval)?;
    let dst = out.get_mut(offset..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(bytes);
    Ok(())
}

/// Fixed 24-byte Linux `struct input_event` ABI record.
///
/// Little-endian wire layout:
/// - `0..8`: `tv_sec` (`i64`)
/// - `8..16`: `tv_usec` (`i64`)
/// - `16..18`: `ev_type` (`u16`)
/// - `18..20`: `code` (`u16`)
/// - `20..24`: `value` (`i32`)
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct InputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

impl InputEvent {
    /// Creates an [`InputEvent`] with explicit timestamp, type, code, and value.
    #[must_use]
    pub const fn new(tv_sec: i64, tv_usec: i64, ev_type: u16, code: u16, value: i32) -> Self {
        Self {
            tv_sec,
            tv_usec,
            ev_type,
            code,
            value,
        }
    }

    /// Creates a `SYN_REPORT` packet delimiter event.
    #[must_use]
    pub const fn syn_report(tv_sec: i64, tv_usec: i64) -> Self {
        Self::new(tv_sec, tv_usec, EV_SYN, SYN_REPORT, 0)
    }

    /// Creates a `SYN_DROPPED` overrun marker event.
    #[must_use]
    pub const fn syn_dropped(tv_sec: i64, tv_usec: i64) -> Self {
        Self::new(tv_sec, tv_usec, EV_SYN, SYN_DROPPED, 0)
    }

    /// Returns `true` if this event is a `SYN_DROPPED` marker.
    #[must_use]
    pub const fn is_syn_dropped(&self) -> bool {
        self.ev_type == EV_SYN && self.code == SYN_DROPPED
    }

    /// Encodes this event as exactly 24 little-endian bytes.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; INPUT_EVENT_SIZE] {
        let mut buf = [0u8; INPUT_EVENT_SIZE];
        let _ = self.encode_le(&mut buf);
        buf
    }

    /// Encodes this event into the first 24 bytes of `out` in little-endian layout.
    ///
    /// Returns [`Errno::Einval`] if `out.len() < INPUT_EVENT_SIZE`.
    pub fn encode_le(&self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < INPUT_EVENT_SIZE {
            return Err(Errno::Einval);
        }
        write_bytes_at(out, 0, &self.tv_sec.to_le_bytes())?;
        write_bytes_at(out, 8, &self.tv_usec.to_le_bytes())?;
        write_bytes_at(out, 16, &self.ev_type.to_le_bytes())?;
        write_bytes_at(out, 18, &self.code.to_le_bytes())?;
        write_bytes_at(out, 20, &self.value.to_le_bytes())?;
        Ok(INPUT_EVENT_SIZE)
    }

    /// Decodes a 24-byte little-endian `struct input_event` from `src`.
    ///
    /// Returns [`Errno::Einval`] if `src.len() < INPUT_EVENT_SIZE`.
    pub fn decode_le(src: &[u8]) -> Result<Self, Errno> {
        if src.len() < INPUT_EVENT_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            tv_sec: read_i64_le(src, 0)?,
            tv_usec: read_i64_le(src, 8)?,
            ev_type: read_u16_le(src, 16)?,
            code: read_u16_le(src, 18)?,
            value: read_i32_le(src, 20)?,
        })
    }

    /// Feeds the canonical 24-byte representation into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

/// Fixed-capacity FIFO `evdev` ring buffer with `SYN_DROPPED` overrun recovery.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct EvdevQueue<const CAP: usize = DEFAULT_QUEUE_CAP> {
    buf: [Option<InputEvent>; CAP],
    head: usize,
    len: usize,
    dropped_count: u64,
    syn_dropped_pending: bool,
}

impl<const CAP: usize> Default for EvdevQueue<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> EvdevQueue<CAP> {
    /// Creates an empty [`EvdevQueue`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [None; CAP],
            head: 0,
            len: 0,
            dropped_count: 0,
            syn_dropped_pending: false,
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    #[must_use]
    pub const fn pending_len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    #[must_use]
    pub const fn has_syn_dropped(&self) -> bool {
        self.syn_dropped_pending
    }

    /// Pushes an [`InputEvent`] into the ring buffer.
    ///
    /// On overrun (`len >= CAP`), resets the queue cleanly, inserts a single
    /// `SYN_DROPPED` event carrying `event`'s timestamp, increments `dropped_count`,
    /// sets `has_syn_dropped`, and returns `false`.
    /// Returns `true` when `event` is queued normally.
    pub fn push(&mut self, event: InputEvent) -> bool {
        if CAP == 0 {
            self.dropped_count = self.dropped_count.saturating_add(1);
            self.syn_dropped_pending = true;
            return false;
        }
        if self.len >= CAP {
            self.buf = [None; CAP];
            self.head = 0;
            self.len = 1;
            if let Some(slot) = self.buf.get_mut(0) {
                *slot = Some(InputEvent::syn_dropped(event.tv_sec, event.tv_usec));
            }
            self.dropped_count = self.dropped_count.saturating_add(1);
            self.syn_dropped_pending = true;
            return false;
        }
        let tail = self
            .head
            .checked_add(self.len)
            .and_then(|s| s.checked_rem(CAP));
        if let Some(idx) = tail
            && let Some(slot) = self.buf.get_mut(idx)
        {
            *slot = Some(event);
            self.len = self.len.saturating_add(1);
            return true;
        }
        false
    }

    /// Pops the oldest event in FIFO order, or returns [`Errno::Eagain`] when empty.
    pub fn read_event(&mut self) -> Result<InputEvent, Errno> {
        if self.len == 0 || CAP == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.buf.get_mut(self.head).ok_or(Errno::Eoverflow)?;
        let ev = slot.take().ok_or(Errno::Eagain)?;
        self.head = self
            .head
            .checked_add(1)
            .and_then(|h| h.checked_rem(CAP))
            .ok_or(Errno::Eoverflow)?;
        self.len = self.len.saturating_sub(1);
        if ev.is_syn_dropped() {
            self.syn_dropped_pending = false;
        }
        Ok(ev)
    }

    /// Reads as many complete 24-byte [`InputEvent`] records as fit in `out`.
    ///
    /// - Returns [`Errno::Einval`] if `out.len() < INPUT_EVENT_SIZE`.
    /// - Returns [`Errno::Eagain`] if the queue is empty.
    pub fn read_into(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.len() < INPUT_EVENT_SIZE {
            return Err(Errno::Einval);
        }
        if self.len == 0 {
            return Err(Errno::Eagain);
        }
        let max_records = out
            .len()
            .checked_div(INPUT_EVENT_SIZE)
            .ok_or(Errno::Einval)?;
        let count = if max_records < self.len {
            max_records
        } else {
            self.len
        };
        let mut written: usize = 0;
        for _ in 0..count {
            let ev = self.read_event()?;
            let end = written
                .checked_add(INPUT_EVENT_SIZE)
                .ok_or(Errno::Eoverflow)?;
            let dst = out.get_mut(written..end).ok_or(Errno::Eoverflow)?;
            ev.encode_le(dst)?;
            written = end;
        }
        Ok(written)
    }

    /// Checks all internal invariants of this queue.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > CAP {
            return Err(Errno::Eoverflow);
        }
        if CAP == 0 {
            if self.head != 0 || self.len != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if self.head >= CAP {
            return Err(Errno::Einval);
        }
        let active = self.buf.iter().flatten().count();
        if active != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Feeds the complete canonical queue state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.dropped_count);
        hasher.write_u32(u32::from(self.syn_dropped_pending));
        if CAP == 0 {
            return;
        }
        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(CAP));
            if let Some(i) = idx
                && let Some(Some(ev)) = self.buf.get(i)
            {
                ev.hash_state(hasher);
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
