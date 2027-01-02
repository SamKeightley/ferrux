// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity kernel log ring buffer (`printk` / `/dev/kmsg` /
//! `syslog(2)`) for Ferrux (`no_std`, zero `unsafe`, zero heap allocation).
//!
//! Provides:
//! - [`KmsgRecord`]: structured log record with monotonic sequence number,
//!   nanosecond timestamp, facility, log level (`0..=7`), and bounded text payload.
//! - [`KmsgRing`]: wraparound ring buffer overwriting oldest records on overflow,
//!   with per-reader cursor tracking ([`KmsgReader`]) that returns `Errno::Epipe`
//!   when a reader falls behind overwritten sequences.
//! - `/dev/kmsg` line formatting (`<pri>,<seq>,<ts_us>,-;<msg>\n`) directly into
//!   a caller-supplied buffer.
//! - `syslog(2)` action subset: `READ_ALL`, `CLEAR`, `CONSOLE_LEVEL`,
//!   `SIZE_BUFFER`, and `SIZE_UNREAD`.
//! - [`KmsgRing::hash_state`]: deterministic 64-bit FNV-1a state digest.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Default number of structured records retained in [`KmsgRing`].
pub const KMSG_MAX_RECORDS: usize = 64;
/// Maximum payload byte length per [`KmsgRecord`].
pub const KMSG_MAX_MSG_LEN: usize = 256;
/// Standard Linux kernel log facility (`LOG_KERN`).
pub const KMSG_FACILITY_KERN: u8 = 0;
/// Maximum valid syslog/printk log level (`0 = EMERG ..= 7 = DEBUG`).
pub const KMSG_MAX_LEVEL: u8 = 7;
/// Minimum valid console log level accepted by `SYSLOG_ACTION_CONSOLE_LEVEL`.
pub const KMSG_MIN_CONSOLE_LEVEL: u8 = 1;
/// Maximum valid console log level (`KERN_DEBUG + 1`, Linux `CONSOLE_LOGLEVEL_MOTORMOUTH`).
pub const KMSG_MAX_CONSOLE_LEVEL: u8 = 8;
/// Default console log level (`0..=7` all visible).
pub const KMSG_DEFAULT_CONSOLE_LEVEL: u8 = 7;

/// Structured kernel log record stored inside [`KmsgRing`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KmsgRecord {
    /// Monotonic sequence number assigned on `printk`.
    pub seq: u64,
    /// Timestamp in nanoseconds.
    pub ts_ns: u64,
    /// Syslog facility identifier.
    pub facility: u8,
    /// Log level (`0..=7`).
    pub level: u8,
    msg: [u8; KMSG_MAX_MSG_LEN],
    len: usize,
}

impl KmsgRecord {
    /// Returns the raw message payload bytes (without trailing newline).
    #[must_use]
    pub fn msg_bytes(&self) -> &[u8] {
        self.msg.get(..self.len).unwrap_or(&[])
    }

    /// Computes the Linux `/dev/kmsg` priority field: `(facility << 3) | level`.
    #[must_use]
    pub const fn priority(&self) -> u32 {
        ((self.facility as u32) << 3) | (self.level as u32)
    }

    /// Timestamp converted to microseconds (`ts_ns / 1_000`).
    #[must_use]
    pub const fn ts_us(&self) -> u64 {
        match self.ts_ns.checked_div(1_000) {
            Some(us) => us,
            None => 0,
        }
    }

    /// Formats this record as `<pri>,<seq>,<ts_us>,-;<msg>\n` into `out`.
    ///
    /// Returns the number of bytes written, or `Err(Errno::Einval)` if `out`
    /// is too small to hold the full formatted line.
    pub fn format_kmsg_line(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let mut pos = 0usize;
        push_u64_dec(out, &mut pos, u64::from(self.priority()))?;
        push_byte(out, &mut pos, b',')?;
        push_u64_dec(out, &mut pos, self.seq)?;
        push_byte(out, &mut pos, b',')?;
        push_u64_dec(out, &mut pos, self.ts_us())?;
        push_bytes(out, &mut pos, b",-;")?;
        push_bytes(out, &mut pos, self.msg_bytes())?;
        push_byte(out, &mut pos, b'\n')?;
        Ok(pos)
    }

    /// Returns the exact byte length produced by [`Self::format_kmsg_line`].
    #[must_use]
    pub fn formatted_len(&self) -> usize {
        u64_dec_len(u64::from(self.priority()))
            .saturating_add(1) // ','
            .saturating_add(u64_dec_len(self.seq))
            .saturating_add(1) // ','
            .saturating_add(u64_dec_len(self.ts_us()))
            .saturating_add(3) // ",-;"
            .saturating_add(self.len)
            .saturating_add(1) // '\n'
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.seq);
        hasher.write_u64(self.ts_ns);
        hasher.write_bytes(&[self.facility, self.level]);
        hasher.write_u64(self.len as u64);
        hasher.write_bytes(self.msg_bytes());
    }
}

/// Independent reader cursor for `/dev/kmsg`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KmsgReader {
    next_seq: u64,
    max_level: u8,
}

impl Default for KmsgReader {
    fn default() -> Self {
        Self::new()
    }
}

impl KmsgReader {
    /// Creates a new reader positioned at sequence `0`, accepting levels `0..=7`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_seq: 0,
            max_level: KMSG_MAX_LEVEL,
        }
    }

    /// Creates a reader that only yields records with `level <= max_level`.
    pub const fn with_max_level(max_level: u8) -> Result<Self, Errno> {
        if max_level > KMSG_MAX_LEVEL {
            return Err(Errno::Einval);
        }
        Ok(Self {
            next_seq: 0,
            max_level,
        })
    }

    /// Returns the next sequence number this reader expects to consume.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the inclusive maximum log level filter for this reader.
    #[must_use]
    pub const fn max_level(&self) -> u8 {
        self.max_level
    }

    /// Updates the inclusive maximum log level filter (`0..=7`).
    pub const fn set_max_level(&mut self, max_level: u8) -> Result<(), Errno> {
        if max_level > KMSG_MAX_LEVEL {
            return Err(Errno::Einval);
        }
        self.max_level = max_level;
        Ok(())
    }
}

/// Subset of Linux `syslog(2)` actions supported by [`KmsgRing::syslog`].
#[derive(Debug, PartialEq, Eq)]
pub enum SyslogAction<'a> {
    /// Format unread records (since last `Clear`) into the caller buffer.
    ReadAll(&'a mut [u8]),
    /// Advance the `syslog` read-clear watermark to the current head.
    Clear,
    /// Set the active console log level (`1..=7`).
    ConsoleLevel(u8),
    /// Query total ring buffer capacity in bytes.
    SizeBuffer,
    /// Query formatted byte count of unread records since last `Clear`.
    SizeUnread,
}

/// Result returned by [`KmsgRing::syslog`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SyslogResult {
    /// Number of bytes written by [`SyslogAction::ReadAll`].
    BytesRead(usize),
    /// Size in bytes returned by [`SyslogAction::SizeBuffer`] or [`SyslogAction::SizeUnread`].
    Size(usize),
    /// Unit acknowledgment for mutating actions.
    Ok,
}

/// Fixed-capacity deterministic kernel log ring buffer.
#[derive(Debug)]
pub struct KmsgRing<const N: usize = KMSG_MAX_RECORDS> {
    slots: [Option<KmsgRecord>; N],
    head: usize,
    count: usize,
    next_seq: u64,
    clear_seq: u64,
    console_level: u8,
}

impl<const N: usize> Default for KmsgRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KmsgRing<N> {
    /// Creates an empty kernel log ring buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            head: 0,
            count: 0,
            next_seq: 0,
            clear_seq: 0,
            console_level: KMSG_DEFAULT_CONSOLE_LEVEL,
        }
    }

    /// Returns the number of live records currently stored in the ring.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no records are stored in the ring.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the maximum number of records retained before wraparound.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the next monotonic sequence number to be assigned.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the oldest sequence number currently retained, if non-empty.
    #[must_use]
    pub const fn oldest_seq(&self) -> Option<u64> {
        if self.count == 0 {
            None
        } else {
            Some(self.next_seq.saturating_sub(self.count as u64))
        }
    }

    /// Returns the current console log level (`1..=7`).
    #[must_use]
    pub const fn console_level(&self) -> u8 {
        self.console_level
    }

    /// Returns `true` if a record with `level` would be emitted to the console.
    #[must_use]
    pub const fn is_console_visible(&self, level: u8) -> bool {
        level <= KMSG_MAX_LEVEL && level < self.console_level
    }

    fn slot_index_for_offset(&self, offset_from_oldest: usize) -> Option<usize> {
        if N == 0 || offset_from_oldest >= self.count {
            return None;
        }
        let start = if self.count < N { 0 } else { self.head };
        start
            .checked_add(offset_from_oldest)
            .and_then(|v| v.checked_rem(N))
    }

    fn record_by_seq(&self, seq: u64) -> Option<&KmsgRecord> {
        let oldest = self.oldest_seq()?;
        if seq < oldest || seq >= self.next_seq {
            return None;
        }
        let offset = usize::try_from(seq.checked_sub(oldest)?).ok()?;
        let slot_idx = self.slot_index_for_offset(offset)?;
        self.slots.get(slot_idx).and_then(Option::as_ref)
    }

    /// Appends a structured kernel log record, overwriting the oldest entry when full.
    ///
    /// Control characters (`< 0x20`, `0x7F`, including `\n`) and `\` are escaped as
    /// `\xHH` on ingestion to prevent `/dev/kmsg` log-line forging. Escaped payloads
    /// longer than [`KMSG_MAX_MSG_LEN`] are truncated on clean escape boundaries.
    /// Returns the assigned monotonic sequence number.
    pub fn printk(
        &mut self,
        facility: u8,
        level: u8,
        ts: LogicalTick,
        msg: &[u8],
    ) -> Result<u64, Errno> {
        if N == 0 || level > KMSG_MAX_LEVEL {
            return Err(Errno::Einval);
        }

        let mut buf = [0u8; KMSG_MAX_MSG_LEN];
        let copy_len = escape_kmsg_msg(msg, &mut buf);

        let seq = self.next_seq;
        let record = KmsgRecord {
            seq,
            ts_ns: ts.0,
            facility,
            level,
            msg: buf,
            len: copy_len,
        };

        if let Some(slot) = self.slots.get_mut(self.head) {
            *slot = Some(record);
        }
        self.head = self.head.wrapping_add(1).checked_rem(N).unwrap_or(0);
        if self.count < N {
            self.count = self.count.saturating_add(1);
        }
        self.next_seq = self.next_seq.saturating_add(1);

        if let Some(oldest) = self.oldest_seq()
            && self.clear_seq < oldest
        {
            self.clear_seq = oldest;
        }

        Ok(seq)
    }

    /// Reads the next record matching `reader.max_level()`.
    ///
    /// If `reader` has fallen behind overwritten records, its cursor is
    /// advanced to the oldest retained sequence and `Err(Errno::Epipe)` is
    /// returned.
    pub fn read_record(&self, reader: &mut KmsgReader) -> Result<Option<KmsgRecord>, Errno> {
        let Some(oldest) = self.oldest_seq() else {
            return Ok(None);
        };

        if reader.next_seq < oldest {
            reader.next_seq = oldest;
            return Err(Errno::Epipe);
        }

        while reader.next_seq < self.next_seq {
            let seq = reader.next_seq;
            reader.next_seq = seq.saturating_add(1);
            if let Some(rec) = self.record_by_seq(seq)
                && rec.level <= reader.max_level
            {
                return Ok(Some(*rec));
            }
        }

        Ok(None)
    }

    /// Reads and formats the next matching record as `<pri>,<seq>,<ts_us>,-;<msg>\n`.
    ///
    /// If `out` is too small for the record, `reader` is not advanced and
    /// `Err(Errno::Einval)` is returned.
    pub fn read_kmsg_line(
        &self,
        reader: &mut KmsgReader,
        out: &mut [u8],
    ) -> Result<Option<usize>, Errno> {
        let mut cursor = *reader;
        match self.read_record(&mut cursor) {
            Err(Errno::Epipe) => {
                *reader = cursor;
                Err(Errno::Epipe)
            }
            Err(e) => Err(e),
            Ok(None) => {
                *reader = cursor;
                Ok(None)
            }
            Ok(Some(rec)) => {
                let written = rec.format_kmsg_line(out)?;
                *reader = cursor;
                Ok(Some(written))
            }
        }
    }

    /// Executes a `syslog(2)` action against this ring buffer.
    pub fn syslog(&mut self, action: SyslogAction<'_>) -> Result<SyslogResult, Errno> {
        match action {
            SyslogAction::Clear => {
                self.clear_seq = self.next_seq;
                Ok(SyslogResult::Ok)
            }
            SyslogAction::ConsoleLevel(level) => {
                if !(KMSG_MIN_CONSOLE_LEVEL..=KMSG_MAX_CONSOLE_LEVEL).contains(&level) {
                    return Err(Errno::Einval);
                }
                self.console_level = level;
                Ok(SyslogResult::Ok)
            }
            SyslogAction::SizeBuffer => Ok(SyslogResult::Size(N.saturating_mul(KMSG_MAX_MSG_LEN))),
            SyslogAction::SizeUnread => {
                let mut total = 0usize;
                let start = self
                    .oldest_seq()
                    .map_or(self.clear_seq, |o| o.max(self.clear_seq));
                let mut seq = start;
                while seq < self.next_seq {
                    if let Some(rec) = self.record_by_seq(seq) {
                        total = total.saturating_add(rec.formatted_len());
                    }
                    seq = seq.saturating_add(1);
                }
                Ok(SyslogResult::Size(total))
            }
            SyslogAction::ReadAll(out) => {
                let mut written = 0usize;
                let start = self
                    .oldest_seq()
                    .map_or(self.clear_seq, |o| o.max(self.clear_seq));
                let mut seq = start;
                while seq < self.next_seq {
                    if let Some(rec) = self.record_by_seq(seq) {
                        let Some(rem) = out.get_mut(written..) else {
                            break;
                        };
                        match rec.format_kmsg_line(rem) {
                            Ok(n) => {
                                written = written.saturating_add(n);
                            }
                            Err(_) => break,
                        }
                    }
                    seq = seq.saturating_add(1);
                }
                Ok(SyslogResult::BytesRead(written))
            }
        }
    }

    /// Computes a deterministic 64-bit FNV-1a digest over the ring state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(N as u64);
        hasher.write_u64(self.count as u64);
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.clear_seq);
        hasher.write_bytes(&[self.console_level]);

        if let Some(oldest) = self.oldest_seq() {
            let mut seq = oldest;
            while seq < self.next_seq {
                if let Some(rec) = self.record_by_seq(seq) {
                    rec.hash_into(&mut hasher);
                }
                seq = seq.saturating_add(1);
            }
        }
        hasher.finish()
    }

    /// Checks internal structural invariants across the ring buffer.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        if self.count > N {
            return Err("ring count exceeds capacity");
        }
        if N > 0 && self.head >= N {
            return Err("ring head out of bounds");
        }
        if self.console_level < KMSG_MIN_CONSOLE_LEVEL
            || self.console_level > KMSG_MAX_CONSOLE_LEVEL
        {
            return Err("console_level out of bounds");
        }
        if self.clear_seq > self.next_seq {
            return Err("clear_seq ahead of next_seq");
        }
        if let Some(oldest) = self.oldest_seq() {
            let mut seq = oldest;
            while seq < self.next_seq {
                let rec = self
                    .record_by_seq(seq)
                    .ok_or("missing record in active sequence range")?;
                if rec.seq != seq {
                    return Err("record sequence mismatch");
                }
                if rec.level > KMSG_MAX_LEVEL {
                    return Err("record level out of bounds");
                }
                if rec.len > KMSG_MAX_MSG_LEN {
                    return Err("record payload length out of bounds");
                }
                if rec.msg_bytes().iter().any(|&b| b < 0x20 || b == 0x7f) {
                    return Err("unescaped control byte in record");
                }
                seq = seq.saturating_add(1);
            }
        }
        Ok(())
    }
}

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

fn escape_kmsg_msg(src: &[u8], dst: &mut [u8; KMSG_MAX_MSG_LEN]) -> usize {
    let mut pos = 0usize;
    for &b in src {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            let Some(end) = pos.checked_add(4) else {
                break;
            };
            if end > KMSG_MAX_MSG_LEN {
                break;
            }
            let hi = HEX_LOWER.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
            let lo = HEX_LOWER
                .get(usize::from(b & 0x0f))
                .copied()
                .unwrap_or(b'0');
            if let Some(slice) = dst.get_mut(pos..end) {
                slice.copy_from_slice(&[b'\\', b'x', hi, lo]);
            }
            pos = end;
        } else {
            let Some(slot) = dst.get_mut(pos) else {
                break;
            };
            *slot = b;
            pos = pos.saturating_add(1);
        }
    }
    pos
}

fn push_byte(out: &mut [u8], pos: &mut usize, byte: u8) -> Result<(), Errno> {
    let slot = out.get_mut(*pos).ok_or(Errno::Einval)?;
    *slot = byte;
    *pos = pos.saturating_add(1);
    Ok(())
}

fn push_bytes(out: &mut [u8], pos: &mut usize, bytes: &[u8]) -> Result<(), Errno> {
    let end = pos.checked_add(bytes.len()).ok_or(Errno::Einval)?;
    let dst = out.get_mut(*pos..end).ok_or(Errno::Einval)?;
    dst.copy_from_slice(bytes);
    *pos = end;
    Ok(())
}

fn push_u64_dec(out: &mut [u8], pos: &mut usize, mut val: u64) -> Result<(), Errno> {
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    if val == 0 {
        return push_byte(out, pos, b'0');
    }
    while val > 0 {
        let rem = val.checked_rem(10).unwrap_or(0);
        let d = u8::try_from(rem).unwrap_or(0);
        if let Some(slot) = digits.get_mut(len) {
            *slot = b'0'.saturating_add(d);
            len = len.saturating_add(1);
        }
        val = val.checked_div(10).unwrap_or(0);
    }
    while len > 0 {
        len = len.saturating_sub(1);
        let byte = digits.get(len).copied().unwrap_or(b'0');
        push_byte(out, pos, byte)?;
    }
    Ok(())
}

const fn u64_dec_len(mut val: u64) -> usize {
    if val == 0 {
        return 1;
    }
    let mut len = 0usize;
    while val > 0 {
        len = len.saturating_add(1);
        val = match val.checked_div(10) {
            Some(q) => q,
            None => 0,
        };
    }
    len
}
