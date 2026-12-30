//! Deterministic Ring-A Linux audit subsystem for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap implementation of:
//! - [`AuditKind`] and [`AuditRecord`]: structured audit records with monotonic
//!   sequence IDs and [`LogicalTick`] timestamps.
//! - [`AuditFilterRule`] and [`AuditAction`]: match by `syscall`, `uid`, `pid`,
//!   and `arch` with `Never` / `Always` outcomes.
//! - [`RateLimit`] and [`AuditSubsystem`]: bounded backlog ring buffer with
//!   explicit `lost_count` accounting, deterministic formatting into a caller
//!   buffer, and canonical state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use ferrux_types::{DeterministicHasher, Errno, LogicalTick, Pid, Uid};

/// Default bounded backlog capacity for [`AuditSubsystem`].
pub const DEFAULT_BACKLOG_CAP: usize = 32;

/// Default maximum number of filter rules stored in [`AuditSubsystem`].
pub const DEFAULT_MAX_RULES: usize = 16;

/// Maximum inline payload bytes stored per [`AuditRecord`].
pub const MAX_MSG_LEN: usize = 128;

/// Linux `AUDIT_USER_AUTH` record type.
pub const AUDIT_USER_AUTH: u16 = 1100;
/// Linux `AUDIT_SYSCALL` record type.
pub const AUDIT_SYSCALL: u16 = 1300;
/// Linux `AUDIT_PATH` record type.
pub const AUDIT_PATH: u16 = 1302;
/// Linux `AUDIT_CONFIG_CHANGE` record type.
pub const AUDIT_CONFIG_CHANGE: u16 = 1305;
/// Linux `AUDIT_EXECVE` record type.
pub const AUDIT_EXECVE: u16 = 1309;
/// Linux `AUDIT_AVC` record type.
pub const AUDIT_AVC: u16 = 1400;

/// Fixed-slice `core::fmt::Write` adapter that avoids indexing/slicing panics.
struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn written(&self) -> usize {
        self.pos
    }
}

impl Write for BufWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let end = self.pos.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}

/// Structured Linux audit record kinds.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u16)]
pub enum AuditKind {
    Syscall = AUDIT_SYSCALL,
    Execve = AUDIT_EXECVE,
    Path = AUDIT_PATH,
    Avc = AUDIT_AVC,
    UserAuth = AUDIT_USER_AUTH,
    ConfigChange = AUDIT_CONFIG_CHANGE,
}

impl AuditKind {
    /// Returns the numeric Linux `AUDIT_*` record type identifier.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Returns the canonical uppercase Linux audit type name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syscall => "SYSCALL",
            Self::Execve => "EXECVE",
            Self::Path => "PATH",
            Self::Avc => "AVC",
            Self::UserAuth => "USER_AUTH",
            Self::ConfigChange => "CONFIG_CHANGE",
        }
    }
}

/// Action taken when an [`AuditFilterRule`] matches an [`AuditEvent`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum AuditAction {
    Never,
    Always,
}

/// Filter rule matching audit events by optional `syscall`, `uid`, `pid`, and `arch`.
///
/// Any `None` field acts as a wildcard.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct AuditFilterRule {
    pub syscall: Option<u32>,
    pub uid: Option<Uid>,
    pub pid: Option<Pid>,
    pub arch: Option<u32>,
    pub action: AuditAction,
}

impl AuditFilterRule {
    /// Returns `true` if all specified criteria match `event`.
    #[must_use]
    pub const fn matches(&self, event: &AuditEvent) -> bool {
        if let Some(sc) = self.syscall
            && sc != event.syscall
        {
            return false;
        }
        if let Some(uid) = self.uid
            && uid.0 != event.uid.0
        {
            return false;
        }
        if let Some(pid) = self.pid
            && pid.0 != event.pid.0
        {
            return false;
        }
        if let Some(arch) = self.arch
            && arch != event.arch
        {
            return false;
        }
        true
    }

    /// Feeds this rule's canonical representation into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.syscall.is_some()));
        hasher.write_u32(self.syscall.unwrap_or(0));
        hasher.write_u32(u32::from(self.uid.is_some()));
        hasher.write_u32(self.uid.map_or(0, |u| u.0));
        hasher.write_u32(u32::from(self.pid.is_some()));
        hasher.write_u32(self.pid.map_or(0, |p| p.0));
        hasher.write_u32(u32::from(self.arch.is_some()));
        hasher.write_u32(self.arch.unwrap_or(0));
        hasher.write_u32(match self.action {
            AuditAction::Never => 0,
            AuditAction::Always => 1,
        });
    }
}

/// Unsequenced audit event submitted to [`AuditSubsystem::emit`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub kind: AuditKind,
    pub syscall: u32,
    pub pid: Pid,
    pub uid: Uid,
    pub arch: u32,
    pub success: bool,
    msg: [u8; MAX_MSG_LEN],
    msg_len: usize,
}

impl AuditEvent {
    /// Creates an event with an empty message payload.
    #[must_use]
    pub const fn new(
        kind: AuditKind,
        syscall: u32,
        pid: Pid,
        uid: Uid,
        arch: u32,
        success: bool,
    ) -> Self {
        Self {
            kind,
            syscall,
            pid,
            uid,
            arch,
            success,
            msg: [0u8; MAX_MSG_LEN],
            msg_len: 0,
        }
    }

    /// Attaches a bounded message payload (`<= MAX_MSG_LEN` bytes).
    pub fn with_message(mut self, payload: &[u8]) -> Result<Self, Errno> {
        if payload.len() > MAX_MSG_LEN {
            return Err(Errno::E2big);
        }
        let dst = self.msg.get_mut(0..payload.len()).ok_or(Errno::E2big)?;
        dst.copy_from_slice(payload);
        self.msg_len = payload.len();
        Ok(self)
    }

    /// Returns the attached message bytes.
    #[must_use]
    pub fn msg_bytes(&self) -> &[u8] {
        self.msg.get(0..self.msg_len).unwrap_or(&[])
    }
}

/// Sequenced, timestamped audit record stored in the backlog ring.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub tick: LogicalTick,
    pub kind: AuditKind,
    pub syscall: u32,
    pub pid: Pid,
    pub uid: Uid,
    pub arch: u32,
    pub success: bool,
    msg: [u8; MAX_MSG_LEN],
    msg_len: usize,
}

impl AuditRecord {
    /// Returns the attached message bytes.
    #[must_use]
    pub fn msg_bytes(&self) -> &[u8] {
        self.msg.get(0..self.msg_len).unwrap_or(&[])
    }

    /// Deterministically formats this record into `out` in Linux audit text format.
    ///
    /// Format:
    /// `type=<KIND> msg=audit(<sec>.<msec>:<seq>): arch=<hex> syscall=<n> success=<yes|no> pid=<p> uid=<u> msg=<text>\n`
    ///
    /// Returns [`Errno::Enospc`] if `out` is too small.
    pub fn format_into(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let mut w = BufWriter::new(out);
        let secs = self.tick.0.checked_div(1_000_000_000).unwrap_or(0);
        let rem_ns = self.tick.0.checked_rem(1_000_000_000).unwrap_or(0);
        let msecs = rem_ns.checked_div(1_000_000).unwrap_or(0);
        let success_str = if self.success { "yes" } else { "no" };

        write!(
            w,
            "type={} msg=audit({}.{:03}:{}): arch=0x{:x} syscall={} success={} pid={} uid={}",
            self.kind.as_str(),
            secs,
            msecs,
            self.seq,
            self.arch,
            self.syscall,
            success_str,
            self.pid.0,
            self.uid.0,
        )
        .map_err(|_| Errno::Enospc)?;

        let payload = self.msg_bytes();
        if !payload.is_empty() {
            w.write_str(" msg=\"").map_err(|_| Errno::Enospc)?;
            for &b in payload {
                if (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\' {
                    let ch = char::from(b);
                    write!(w, "{ch}").map_err(|_| Errno::Enospc)?;
                } else {
                    write!(w, "\\x{b:02x}").map_err(|_| Errno::Enospc)?;
                }
            }
            w.write_str("\"").map_err(|_| Errno::Enospc)?;
        }

        w.write_str("\n").map_err(|_| Errno::Enospc)?;
        Ok(w.written())
    }

    /// Feeds the canonical representation of this record into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.seq);
        hasher.write_u64(self.tick.0);
        hasher.write_u32(u32::from(self.kind.code()));
        hasher.write_u32(self.syscall);
        hasher.write_u32(self.pid.0);
        hasher.write_u32(self.uid.0);
        hasher.write_u32(self.arch);
        hasher.write_u32(u32::from(self.success));
        hasher.write_u64(self.msg_len as u64);
        hasher.write_bytes(self.msg_bytes());
    }
}

/// Fixed-window rate limiter for emitted audit records.
///
/// Setting `window_ns` to `0` disables rate limiting.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct RateLimit {
    window_ns: u64,
    max_events: u32,
    window_start_ns: u64,
    window_count: u32,
}

impl RateLimit {
    /// Creates a disabled rate limiter.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            window_ns: 0,
            max_events: 0,
            window_start_ns: 0,
            window_count: 0,
        }
    }

    /// Creates a rate limiter allowing at most `max_events` per `window_ns` interval.
    #[must_use]
    pub const fn new(window_ns: u64, max_events: u32) -> Self {
        Self {
            window_ns,
            max_events,
            window_start_ns: 0,
            window_count: 0,
        }
    }

    /// Checks whether an event at `tick` is permitted, updating the window counter if allowed.
    pub fn check_and_record(&mut self, tick: LogicalTick) -> bool {
        if self.window_ns == 0 {
            return true;
        }
        let elapsed = tick.0.saturating_sub(self.window_start_ns);
        if elapsed >= self.window_ns {
            self.window_start_ns = tick.0;
            self.window_count = 0;
        }
        if self.window_count >= self.max_events {
            return false;
        }
        self.window_count = self.window_count.saturating_add(1);
        true
    }

    /// Feeds the rate-limiter state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.window_ns);
        hasher.write_u32(self.max_events);
        hasher.write_u64(self.window_start_ns);
        hasher.write_u32(self.window_count);
    }
}

/// Deterministic, fixed-capacity Linux audit subsystem.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct AuditSubsystem<
    const BACKLOG: usize = DEFAULT_BACKLOG_CAP,
    const MAX_RULES: usize = DEFAULT_MAX_RULES,
> {
    queue: [Option<AuditRecord>; BACKLOG],
    head: usize,
    len: usize,
    rules: [Option<AuditFilterRule>; MAX_RULES],
    rule_len: usize,
    next_seq: u64,
    lost_count: u64,
    rate_limited_count: u64,
    enabled: bool,
    rate_limit: RateLimit,
}

impl<const BACKLOG: usize, const MAX_RULES: usize> Default for AuditSubsystem<BACKLOG, MAX_RULES> {
    fn default() -> Self {
        Self::new(RateLimit::unlimited())
    }
}

impl<const BACKLOG: usize, const MAX_RULES: usize> AuditSubsystem<BACKLOG, MAX_RULES> {
    /// Creates an enabled audit subsystem with the specified [`RateLimit`].
    #[must_use]
    pub const fn new(rate_limit: RateLimit) -> Self {
        Self {
            queue: [None; BACKLOG],
            head: 0,
            len: 0,
            rules: [None; MAX_RULES],
            rule_len: 0,
            next_seq: 1,
            lost_count: 0,
            rate_limited_count: 0,
            enabled: true,
            rate_limit,
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub const fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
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
    pub const fn capacity(&self) -> usize {
        BACKLOG
    }

    #[must_use]
    pub const fn lost_count(&self) -> u64 {
        self.lost_count
    }

    #[must_use]
    pub const fn rate_limited_count(&self) -> u64 {
        self.rate_limited_count
    }

    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.rule_len
    }

    /// Appends a filter rule, returning its index or [`Errno::Enospc`] if full.
    pub fn add_rule(&mut self, rule: AuditFilterRule) -> Result<usize, Errno> {
        if self.rule_len >= MAX_RULES {
            return Err(Errno::Enospc);
        }
        let idx = self.rule_len;
        let slot = self.rules.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(rule);
        self.rule_len = self.rule_len.saturating_add(1);
        Ok(idx)
    }

    /// Removes all configured filter rules.
    pub fn clear_rules(&mut self) {
        self.rules = [None; MAX_RULES];
        self.rule_len = 0;
    }

    /// Evaluates filter rules in insertion order; first match wins.
    fn evaluate_rules(&self, event: &AuditEvent) -> Option<AuditAction> {
        for idx in 0..self.rule_len {
            if let Some(Some(rule)) = self.rules.get(idx)
                && rule.matches(event)
            {
                return Some(rule.action);
            }
        }
        None
    }

    /// Submits an [`AuditEvent`] at logical timestamp `tick`.
    ///
    /// - Returns `Ok(None)` if suppressed by a `Never` rule or while disabled.
    /// - Returns `Err(Errno::Eagain)` (incrementing `rate_limited_count` and `lost_count`)
    ///   if rejected by the rate-limit window.
    /// - Returns `Err(Errno::Enospc)` (incrementing `lost_count`) if the backlog is full.
    /// - Otherwise enqueues a sequenced [`AuditRecord`] and returns `Ok(Some(seq))`.
    pub fn emit(&mut self, event: AuditEvent, tick: LogicalTick) -> Result<Option<u64>, Errno> {
        if !self.enabled {
            return Ok(None);
        }
        if let Some(AuditAction::Never) = self.evaluate_rules(&event) {
            return Ok(None);
        }
        if !self.rate_limit.check_and_record(tick) {
            self.rate_limited_count = self.rate_limited_count.saturating_add(1);
            self.lost_count = self.lost_count.saturating_add(1);
            return Err(Errno::Eagain);
        }
        if BACKLOG == 0 || self.len >= BACKLOG {
            self.lost_count = self.lost_count.saturating_add(1);
            return Err(Errno::Enospc);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let record = AuditRecord {
            seq,
            tick,
            kind: event.kind,
            syscall: event.syscall,
            pid: event.pid,
            uid: event.uid,
            arch: event.arch,
            success: event.success,
            msg: event.msg,
            msg_len: event.msg_len,
        };

        let tail = self
            .head
            .checked_add(self.len)
            .and_then(|s| s.checked_rem(BACKLOG))
            .ok_or(Errno::Eoverflow)?;
        let slot = self.queue.get_mut(tail).ok_or(Errno::Eoverflow)?;
        *slot = Some(record);
        self.len = self.len.saturating_add(1);
        Ok(Some(seq))
    }

    /// Pops the oldest queued [`AuditRecord`].
    pub fn pop(&mut self) -> Option<AuditRecord> {
        if self.len == 0 || BACKLOG == 0 {
            return None;
        }
        let slot = self.queue.get_mut(self.head)?;
        let record = slot.take()?;
        self.head = self
            .head
            .checked_add(1)
            .and_then(|h| h.checked_rem(BACKLOG))?;
        self.len = self.len.saturating_sub(1);
        Some(record)
    }

    /// Formats the oldest queued record into `out` and pops it only if formatting succeeds.
    pub fn pop_formatted(&mut self, out: &mut [u8]) -> Result<Option<usize>, Errno> {
        if self.len == 0 || BACKLOG == 0 {
            return Ok(None);
        }
        let written = match self.queue.get(self.head) {
            Some(Some(record)) => record.format_into(out)?,
            _ => return Ok(None),
        };
        let _ = self.pop();
        Ok(Some(written))
    }

    /// Checks all internal invariants of this subsystem.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > BACKLOG || self.rule_len > MAX_RULES {
            return Err(Errno::Eoverflow);
        }
        if self.next_seq == 0 {
            return Err(Errno::Einval);
        }
        if BACKLOG == 0 {
            if self.head != 0 || self.len != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if self.head >= BACKLOG {
            return Err(Errno::Einval);
        }
        let mut active: usize = 0;
        for rec in self.queue.iter().flatten() {
            if rec.msg_len > MAX_MSG_LEN || rec.seq == 0 {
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
        hasher.write_u32(u32::from(self.enabled));
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.lost_count);
        hasher.write_u64(self.rate_limited_count);
        self.rate_limit.hash_state(hasher);
        hasher.write_u64(self.rule_len as u64);
        for idx in 0..self.rule_len {
            if let Some(Some(rule)) = self.rules.get(idx) {
                rule.hash_state(hasher);
            }
        }
        hasher.write_u64(self.len as u64);
        if BACKLOG == 0 {
            return;
        }
        for offset in 0..self.len {
            let idx = self
                .head
                .checked_add(offset)
                .and_then(|s| s.checked_rem(BACKLOG));
            if let Some(i) = idx
                && let Some(Some(rec)) = self.queue.get(i)
            {
                rec.hash_state(hasher);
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
