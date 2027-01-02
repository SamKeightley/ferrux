#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, `#![no_std]`, zero-unsafe line-disciplined TTY/PTY state machine.
//!
//! Provides bounded ring buffers, Linux UAPI-compatible [`Termios`] and [`WinSize`]
//! definitions, canonical (`ICANON`) and raw input modes, `ECHO` / `ECHOE` / `ECHONL`,
//! CR/LF input and output translations, `TCGETS` / `TIOCGWINSZ` / `FIONREAD` (plus
//! `TCSETS` / `TIOCSWINSZ`) ioctl handling, and deterministic `hash_state` /
//! `verify_invariants` hooks for simulation testing.

pub mod device;
pub mod pty;

pub use device::{CharDevice, ConsoleDevice, TtyDevice, dev, poll};

use core::slice;
use ferrux_types::{Arena, DeterministicHasher, DevId, Errno, GenId, PollFlags};

/// Capacity in bytes of each bounded TTY ring buffer and canonical line buffer.
/// Must be a non-zero power of two.
pub const TTY_BUF_SIZE: usize = 256;

/// Bitmask for wrapping indices within [`TTY_BUF_SIZE`].
const TTY_BUF_MASK: usize = TTY_BUF_SIZE.saturating_sub(1);

/// Maximum number of concurrent [`Tty`] instances managed by [`TtyTable`].
pub const MAX_TTYS: usize = 16;

/// Number of control characters in [`Termios::c_cc`] (`asm-generic/termbits.h`).
pub const NCCS: usize = 19;

/// Opaque generational handle to a [`Tty`] inside a [`TtyTable`].
pub type TtyId = GenId<Tty>;

/// Linux UAPI TTY/PTY ioctl request codes (`include/uapi/asm-generic/ioctls.h`).
pub mod ioctl {
    /// Get current serial/TTY attributes (`struct termios`).
    pub const TCGETS: u64 = 0x5401;
    /// Set current serial/TTY attributes immediately.
    pub const TCSETS: u64 = 0x5402;
    /// Get current terminal window size (`struct winsize`).
    pub const TIOCGWINSZ: u64 = 0x5413;
    /// Set current terminal window size (`struct winsize`).
    pub const TIOCSWINSZ: u64 = 0x5414;
    /// Query number of bytes immediately available to read from the slave side.
    pub const FIONREAD: u64 = 0x541B;
}

/// Input mode flag bits for [`Termios::c_iflag`].
pub mod iflag {
    /// Ignore break condition on input.
    pub const IGNBRK: u32 = 0x0001;
    /// Signal interrupt on break.
    pub const BRKINT: u32 = 0x0002;
    /// Map NL to CR on input.
    pub const INLCR: u32 = 0x0040;
    /// Ignore carriage return on input.
    pub const IGNCR: u32 = 0x0080;
    /// Map CR to NL on input (unless `IGNCR` is set).
    pub const ICRNL: u32 = 0x0100;
    /// Enable XON/XOFF flow control on output.
    pub const IXON: u32 = 0x0400;
}

/// Output mode flag bits for [`Termios::c_oflag`].
pub mod oflag {
    /// Enable implementation-defined output processing.
    pub const OPOST: u32 = 0x0001;
    /// Map NL to CR-NL on output.
    pub const ONLCR: u32 = 0x0004;
    /// Map CR to NL on output.
    pub const OCRNL: u32 = 0x0008;
    /// Do not output CR at column 0.
    pub const ONOCR: u32 = 0x0010;
    /// Do not output CR.
    pub const ONLRET: u32 = 0x0020;
}

/// Control mode flag bits for [`Termios::c_cflag`].
pub mod cflag {
    /// Default 38400 baud marker.
    pub const B38400: u32 = 0x000F;
    /// 8-bit character size mask.
    pub const CS8: u32 = 0x0030;
    /// Enable receiver.
    pub const CREAD: u32 = 0x0080;
}

/// Local mode flag bits for [`Termios::c_lflag`].
pub mod lflag {
    /// Generate signals when INTR, QUIT, SUSP characters are received.
    pub const ISIG: u32 = 0x0001;
    /// Enable canonical (line-buffered) mode.
    pub const ICANON: u32 = 0x0002;
    /// Echo input characters.
    pub const ECHO: u32 = 0x0008;
    /// Erase preceding character visually (`\b \b`) when `ECHO` and `ICANON` are set.
    pub const ECHOE: u32 = 0x0010;
    /// Kill current line visually when `ECHO` and `ICANON` are set.
    pub const ECHOK: u32 = 0x0020;
    /// Echo NL even if `ECHO` is not set (when `ICANON` is set).
    pub const ECHONL: u32 = 0x0040;
    /// Enable implementation-defined input processing.
    pub const IEXTEN: u32 = 0x8000;
}

/// POSIX `_POSIX_VDISABLE` sentinel (`0`) disabling a `c_cc` control character.
pub const POSIX_VDISABLE: u8 = 0;

/// Indices into [`Termios::c_cc`] (`asm-generic/termbits.h`).
pub mod cc {
    pub const VINTR: usize = 0;
    pub const VQUIT: usize = 1;
    pub const VERASE: usize = 2;
    pub const VKILL: usize = 3;
    pub const VEOF: usize = 4;
    pub const VTIME: usize = 5;
    pub const VMIN: usize = 6;
    pub const VSUSP: usize = 10;
    pub const VEOL: usize = 11;
}

/// Linux UAPI `struct winsize` representation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct WinSize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

impl WinSize {
    /// Default terminal dimensions (24 rows by 80 columns).
    pub const DEFAULT_ROWS: u16 = 24;
    pub const DEFAULT_COLS: u16 = 80;
    /// Serialized size in bytes (`4 * u16`).
    pub const BYTE_LEN: usize = 8;

    /// Creates a new `WinSize` with pixel fields set to zero.
    #[must_use]
    pub const fn new(ws_row: u16, ws_col: u16) -> Self {
        Self {
            ws_row,
            ws_col,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    /// Serializes `WinSize` into little-endian UAPI byte layout.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let r = self.ws_row.to_le_bytes();
        let c = self.ws_col.to_le_bytes();
        let x = self.ws_xpixel.to_le_bytes();
        let y = self.ws_ypixel.to_le_bytes();
        [r[0], r[1], c[0], c[1], x[0], x[1], y[0], y[1]]
    }

    /// Parses `WinSize` from little-endian UAPI byte layout.
    #[must_use]
    pub const fn from_le_bytes(bytes: [u8; Self::BYTE_LEN]) -> Self {
        Self {
            ws_row: u16::from_le_bytes([bytes[0], bytes[1]]),
            ws_col: u16::from_le_bytes([bytes[2], bytes[3]]),
            ws_xpixel: u16::from_le_bytes([bytes[4], bytes[5]]),
            ws_ypixel: u16::from_le_bytes([bytes[6], bytes[7]]),
        }
    }

    /// Feeds window dimensions into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&self.to_le_bytes());
    }
}

impl Default for WinSize {
    fn default() -> Self {
        Self::new(Self::DEFAULT_ROWS, Self::DEFAULT_COLS)
    }
}

/// Linux UAPI `struct termios` representation (`asm-generic/termbits.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; NCCS],
}

impl Termios {
    /// Serialized size in bytes (`4 * u32 + 1 + NCCS = 36`).
    pub const BYTE_LEN: usize = 36;

    /// Returns sane cooked (canonical) terminal defaults: `ICRNL | OPOST | ONLCR | ICANON | ECHO | ECHOE | ECHOK | ISIG`.
    #[must_use]
    pub const fn sane() -> Self {
        let mut c_cc = [0u8; NCCS];
        c_cc[cc::VINTR] = 0x03; // Ctrl-C
        c_cc[cc::VQUIT] = 0x1C; // Ctrl-\
        c_cc[cc::VERASE] = 0x7F; // DEL
        c_cc[cc::VKILL] = 0x15; // Ctrl-U
        c_cc[cc::VEOF] = 0x04; // Ctrl-D
        c_cc[cc::VTIME] = 0;
        c_cc[cc::VMIN] = 1;
        c_cc[cc::VSUSP] = 0x1A; // Ctrl-Z
        Self {
            c_iflag: iflag::ICRNL | iflag::IXON,
            c_oflag: oflag::OPOST | oflag::ONLCR,
            c_cflag: cflag::B38400 | cflag::CS8 | cflag::CREAD,
            c_lflag: lflag::ISIG
                | lflag::ICANON
                | lflag::ECHO
                | lflag::ECHOE
                | lflag::ECHOK
                | lflag::IEXTEN,
            c_line: 0,
            c_cc,
        }
    }

    /// Transitions this `Termios` configuration into POSIX raw mode (`cfmakeraw`).
    pub fn make_raw(&mut self) {
        self.c_iflag &= !(iflag::IGNBRK
            | iflag::BRKINT
            | iflag::INLCR
            | iflag::IGNCR
            | iflag::ICRNL
            | iflag::IXON);
        self.c_oflag &= !oflag::OPOST;
        self.c_lflag &=
            !(lflag::ECHO | lflag::ECHONL | lflag::ICANON | lflag::ISIG | lflag::IEXTEN);
        self.c_cflag |= cflag::CS8;
        if let Some(vmin) = self.c_cc.get_mut(cc::VMIN) {
            *vmin = 1;
        }
        if let Some(vtime) = self.c_cc.get_mut(cc::VTIME) {
            *vtime = 0;
        }
    }

    /// Returns `true` when canonical (line-buffered) mode is active.
    #[must_use]
    pub const fn is_canonical(&self) -> bool {
        (self.c_lflag & lflag::ICANON) != 0
    }

    /// Returns `true` when character echoing is enabled.
    #[must_use]
    pub const fn is_echo(&self) -> bool {
        (self.c_lflag & lflag::ECHO) != 0
    }

    /// Returns `true` when `ECHOE` (visual erase) is enabled.
    #[must_use]
    pub const fn is_echoe(&self) -> bool {
        (self.c_lflag & lflag::ECHOE) != 0
    }

    /// Returns `true` when `ECHONL` (echo newline) is enabled.
    #[must_use]
    pub const fn is_echonl(&self) -> bool {
        (self.c_lflag & lflag::ECHONL) != 0
    }

    /// Returns `true` when output post-processing (`OPOST`) is enabled.
    #[must_use]
    pub const fn is_opost(&self) -> bool {
        (self.c_oflag & oflag::OPOST) != 0
    }

    /// Returns the configured control character at `idx`, if in range.
    #[must_use]
    pub fn control_char(&self, idx: usize) -> Option<u8> {
        self.c_cc.get(idx).copied()
    }

    /// Returns `true` when `byte` matches the enabled (non-`_POSIX_VDISABLE`) control char at `idx`.
    #[must_use]
    pub fn matches_cc(&self, idx: usize, byte: u8) -> bool {
        matches!(self.control_char(idx), Some(ch) if ch != POSIX_VDISABLE && ch == byte)
    }

    /// Serializes `Termios` to a 36-byte little-endian buffer.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        let ifl = self.c_iflag.to_le_bytes();
        let ofl = self.c_oflag.to_le_bytes();
        let cfl = self.c_cflag.to_le_bytes();
        let lfl = self.c_lflag.to_le_bytes();
        if let Some(dst) = out.get_mut(0..4) {
            dst.copy_from_slice(&ifl);
        }
        if let Some(dst) = out.get_mut(4..8) {
            dst.copy_from_slice(&ofl);
        }
        if let Some(dst) = out.get_mut(8..12) {
            dst.copy_from_slice(&cfl);
        }
        if let Some(dst) = out.get_mut(12..16) {
            dst.copy_from_slice(&lfl);
        }
        if let Some(dst) = out.get_mut(16) {
            *dst = self.c_line;
        }
        if let Some(dst) = out.get_mut(17..Self::BYTE_LEN) {
            dst.copy_from_slice(&self.c_cc);
        }
        out
    }

    /// Parses `Termios` from a 36-byte little-endian buffer.
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8; Self::BYTE_LEN]) -> Self {
        let read_u32 = |offset: usize| -> u32 {
            let b0 = bytes.get(offset).copied().unwrap_or(0);
            let b1 = bytes.get(offset.saturating_add(1)).copied().unwrap_or(0);
            let b2 = bytes.get(offset.saturating_add(2)).copied().unwrap_or(0);
            let b3 = bytes.get(offset.saturating_add(3)).copied().unwrap_or(0);
            u32::from_le_bytes([b0, b1, b2, b3])
        };
        let mut c_cc = [0u8; NCCS];
        if let Some(src) = bytes.get(17..Self::BYTE_LEN) {
            c_cc.copy_from_slice(src);
        }
        Self {
            c_iflag: read_u32(0),
            c_oflag: read_u32(4),
            c_cflag: read_u32(8),
            c_lflag: read_u32(12),
            c_line: bytes.get(16).copied().unwrap_or(0),
            c_cc,
        }
    }

    /// Feeds terminal attributes into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.c_iflag);
        hasher.write_u32(self.c_oflag);
        hasher.write_u32(self.c_cflag);
        hasher.write_u32(self.c_lflag);
        hasher.write_bytes(slice::from_ref(&self.c_line));
        hasher.write_bytes(&self.c_cc);
    }
}

impl Default for Termios {
    fn default() -> Self {
        Self::sane()
    }
}

/// Structured result returned by [`Tty::ioctl`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IoctlResult {
    /// Response to [`ioctl::TCGETS`].
    Termios(Termios),
    /// Response to [`ioctl::TIOCGWINSZ`].
    WinSize(WinSize),
    /// Response to [`ioctl::FIONREAD`] (number of readable slave bytes).
    ReadableBytes(u32),
    /// Mutation acknowledged (`TCSETS`, `TIOCSWINSZ`).
    Ok,
}

/// Input argument payload for [`Tty::ioctl`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IoctlArg {
    None,
    Termios(Termios),
    WinSize(WinSize),
}

/// Bounded FIFO ring buffer with power-of-two capacity [`TTY_BUF_SIZE`].
#[derive(Debug, Clone)]
pub struct RingBuf {
    data: [u8; TTY_BUF_SIZE],
    read_pos: usize,
    write_pos: usize,
    len: usize,
}

impl Default for RingBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl RingBuf {
    /// Creates an empty ring buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: [0u8; TTY_BUF_SIZE],
            read_pos: 0,
            write_pos: 0,
            len: 0,
        }
    }

    /// Returns the number of queued bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no bytes are queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the buffer cannot accept any more bytes.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == TTY_BUF_SIZE
    }

    /// Returns the number of free byte slots remaining.
    #[must_use]
    pub const fn available(&self) -> usize {
        TTY_BUF_SIZE.saturating_sub(self.len)
    }

    /// Pushes a single byte into the tail of the ring buffer.
    /// Returns `false` if the buffer is full.
    pub fn push(&mut self, byte: u8) -> bool {
        if self.len >= TTY_BUF_SIZE {
            return false;
        }
        if let Some(slot) = self.data.get_mut(self.write_pos) {
            *slot = byte;
            self.write_pos = self.write_pos.wrapping_add(1) & TTY_BUF_MASK;
            self.len = self.len.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Pops a single byte from the head of the ring buffer.
    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let byte = self.data.get(self.read_pos).copied()?;
        self.read_pos = self.read_pos.wrapping_add(1) & TTY_BUF_MASK;
        self.len = self.len.saturating_sub(1);
        Some(byte)
    }

    /// Reads up to `out.len()` bytes from the head of the ring buffer.
    pub fn read_into(&mut self, out: &mut [u8]) -> usize {
        let mut count = 0usize;
        for slot in out.iter_mut() {
            match self.pop() {
                Some(b) => {
                    *slot = b;
                    count = count.saturating_add(1);
                }
                None => break,
            }
        }
        count
    }

    /// Writes as many bytes as fit from `src` into the tail of the ring buffer.
    pub fn write_from(&mut self, src: &[u8]) -> usize {
        let mut count = 0usize;
        for &b in src {
            if self.push(b) {
                count = count.saturating_add(1);
            } else {
                break;
            }
        }
        count
    }

    /// Clears all buffered bytes while maintaining valid ring invariants.
    pub fn clear(&mut self) {
        self.read_pos = 0;
        self.write_pos = 0;
        self.len = 0;
    }

    /// Checks structural invariants of the bounded ring buffer.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > TTY_BUF_SIZE {
            return Err(Errno::Einval);
        }
        if self.read_pos >= TTY_BUF_SIZE || self.write_pos >= TTY_BUF_SIZE {
            return Err(Errno::Einval);
        }
        let expected_write = self.read_pos.wrapping_add(self.len) & TTY_BUF_MASK;
        if expected_write != self.write_pos {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Deterministically hashes ring metadata and queued bytes in FIFO order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.read_pos).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.write_pos).unwrap_or(0));
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        let mut cursor = self.read_pos;
        let mut remaining = self.len;
        while remaining > 0 {
            if let Some(&b) = self.data.get(cursor) {
                hasher.write_bytes(slice::from_ref(&b));
            }
            cursor = cursor.wrapping_add(1) & TTY_BUF_MASK;
            remaining = remaining.saturating_sub(1);
        }
    }
}

/// Signal event generated by the line discipline when `ISIG` is enabled.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TtySignal {
    Interrupt,
    Quit,
    Suspend,
}

/// Bounded FIFO queue of committed canonical line lengths (`0` denotes an empty-line EOF).
#[derive(Debug, Clone)]
struct LineQueue {
    lens: [usize; TTY_BUF_SIZE],
    head: usize,
    tail: usize,
    len: usize,
}

impl LineQueue {
    const fn new() -> Self {
        Self {
            lens: [0; TTY_BUF_SIZE],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn is_full(&self) -> bool {
        self.len >= TTY_BUF_SIZE
    }

    fn push(&mut self, line_len: usize) -> bool {
        if self.is_full() {
            return false;
        }
        if let Some(slot) = self.lens.get_mut(self.tail) {
            *slot = line_len;
            self.tail = self.tail.wrapping_add(1) & TTY_BUF_MASK;
            self.len = self.len.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn peek_mut(&mut self) -> Option<&mut usize> {
        if self.is_empty() {
            return None;
        }
        self.lens.get_mut(self.head)
    }

    fn pop(&mut self) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let val = self.lens.get(self.head).copied()?;
        self.head = self.head.wrapping_add(1) & TTY_BUF_MASK;
        self.len = self.len.saturating_sub(1);
        Some(val)
    }

    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.len).unwrap_or(0));
        let mut cursor = self.head;
        let mut rem = self.len;
        while rem > 0 {
            if let Some(&n) = self.lens.get(cursor) {
                hasher.write_u64(u64::try_from(n).unwrap_or(0));
            }
            cursor = cursor.wrapping_add(1) & TTY_BUF_MASK;
            rem = rem.saturating_sub(1);
        }
    }
}

/// Deterministic line-disciplined TTY/PTY pair state machine.
#[derive(Debug, Clone)]
pub struct Tty {
    termios: Termios,
    winsize: WinSize,
    /// Line-editing buffer for uncommitted bytes in canonical mode.
    canon_buf: [u8; TTY_BUF_SIZE],
    canon_len: usize,
    /// Committed bytes ready for the slave side to read.
    input_queue: RingBuf,
    /// Per-line boundary lengths for committed canonical records (`0` = empty EOF).
    canon_lines: LineQueue,
    /// Processed slave output and echoed input ready for the master side to read.
    output_queue: RingBuf,
    /// Number of pending EOF markers produced by `VEOF` on an empty canonical line.
    eof_pending: u32,
    /// Whether the master end of the PTY is open.
    master_open: bool,
    /// Whether the slave end of the PTY is open.
    slave_open: bool,
    /// Sticky hangup flag set when the master closes.
    hung_up: bool,
}

impl Default for Tty {
    fn default() -> Self {
        Self::new()
    }
}

impl Tty {
    /// Creates a new TTY/PTY pair in sane canonical mode with 24x80 dimensions.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            termios: Termios::sane(),
            winsize: WinSize::new(WinSize::DEFAULT_ROWS, WinSize::DEFAULT_COLS),
            canon_buf: [0u8; TTY_BUF_SIZE],
            canon_len: 0,
            input_queue: RingBuf::new(),
            canon_lines: LineQueue::new(),
            output_queue: RingBuf::new(),
            eof_pending: 0,
            master_open: true,
            slave_open: true,
            hung_up: false,
        }
    }

    /// Returns a copy of the current [`Termios`] settings.
    #[must_use]
    pub const fn termios(&self) -> Termios {
        self.termios
    }

    /// Updates [`Termios`] settings directly.
    pub fn set_termios(&mut self, termios: Termios) {
        let was_canon = self.termios.is_canonical();
        self.termios = termios;
        // Leaving canonical mode flushes any partial edited line into the readable queue.
        if was_canon && !self.termios.is_canonical() {
            self.flush_canon_to_input();
            self.canon_lines.clear();
        } else if !was_canon && self.termios.is_canonical() {
            self.canon_lines.clear();
        }
    }

    /// Returns a copy of the current [`WinSize`].
    #[must_use]
    pub const fn winsize(&self) -> WinSize {
        self.winsize
    }

    /// Updates [`WinSize`] directly.
    pub fn set_winsize(&mut self, winsize: WinSize) {
        self.winsize = winsize;
    }

    /// Closes the master end, marking the TTY hung up.
    pub fn close_master(&mut self) {
        self.master_open = false;
        self.hung_up = true;
    }

    /// Closes the slave end.
    pub fn close_slave(&mut self) {
        self.slave_open = false;
    }

    /// Returns `true` if the master end has been closed.
    #[must_use]
    pub const fn is_hung_up(&self) -> bool {
        self.hung_up
    }

    /// Returns the number of committed bytes immediately readable by the slave side.
    #[must_use]
    pub const fn slave_readable_len(&self) -> usize {
        self.input_queue.len()
    }

    /// Returns the number of bytes immediately readable by the master side.
    #[must_use]
    pub const fn master_readable_len(&self) -> usize {
        self.output_queue.len()
    }

    /// Returns the number of uncommitted bytes in the canonical line editor buffer.
    #[must_use]
    pub const fn canon_pending_len(&self) -> usize {
        self.canon_len
    }

    /// Returns poll readiness/hangup flags for the slave side (`/dev/console`).
    #[must_use]
    pub const fn poll_slave(&self) -> u32 {
        let mut flags = 0u32;
        if !self.input_queue.is_empty() || !self.canon_lines.is_empty() || self.eof_pending > 0 {
            flags |= poll::POLLIN;
        }
        if !self.hung_up && !self.output_queue.is_full() {
            flags |= poll::POLLOUT;
        }
        if self.hung_up {
            flags |= poll::POLLHUP;
        }
        flags
    }

    /// Returns poll readiness/hangup flags for the master side.
    #[must_use]
    pub const fn poll_master(&self) -> u32 {
        let mut flags = 0u32;
        if !self.output_queue.is_empty() {
            flags |= poll::POLLIN;
        }
        if self.master_open && (self.termios.is_canonical() || !self.input_queue.is_full()) {
            flags |= poll::POLLOUT;
        }
        if !self.slave_open {
            flags |= poll::POLLHUP;
        }
        flags
    }

    /// Handles Linux UAPI ioctl commands (`TCGETS`, `TCSETS`, `TIOCGWINSZ`, `TIOCSWINSZ`, `FIONREAD`).
    pub fn ioctl(&mut self, request: u64, arg: IoctlArg) -> Result<IoctlResult, Errno> {
        match request {
            ioctl::TCGETS => Ok(IoctlResult::Termios(self.termios)),
            ioctl::TCSETS => match arg {
                IoctlArg::Termios(t) => {
                    self.set_termios(t);
                    Ok(IoctlResult::Ok)
                }
                _ => Err(Errno::Einval),
            },
            ioctl::TIOCGWINSZ => Ok(IoctlResult::WinSize(self.winsize)),
            ioctl::TIOCSWINSZ => match arg {
                IoctlArg::WinSize(ws) => {
                    self.set_winsize(ws);
                    Ok(IoctlResult::Ok)
                }
                _ => Err(Errno::Einval),
            },
            ioctl::FIONREAD => {
                let n = u32::try_from(self.input_queue.len()).map_err(|_| Errno::Eoverflow)?;
                Ok(IoctlResult::ReadableBytes(n))
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Feeds raw bytes from the master end (user/terminal input) into the line discipline.
    ///
    /// Returns `(bytes_accepted, optional_signal)`. Stops early if the target buffer is full
    /// or if a signal-generating control character is encountered while `ISIG` is set.
    pub fn master_write(&mut self, src: &[u8]) -> Result<(usize, Option<TtySignal>), Errno> {
        if !self.master_open {
            return Err(Errno::Eio);
        }
        let mut accepted = 0usize;
        for &raw in src {
            let translated = match self.translate_input_byte(raw) {
                Some(b) => b,
                None => {
                    accepted = accepted.saturating_add(1);
                    continue;
                }
            };

            if (self.termios.c_lflag & lflag::ISIG) != 0
                && let Some(sig) = self.match_signal(translated)
            {
                accepted = accepted.saturating_add(1);
                if self.termios.is_echo() {
                    self.echo_control_char(translated);
                }
                return Ok((accepted, Some(sig)));
            }

            if self.termios.is_canonical() {
                if !self.handle_canonical_byte(translated) {
                    break;
                }
            } else {
                if !self.input_queue.push(translated) {
                    break;
                }
                if self.termios.is_echo() {
                    let _ = self.write_output_byte(translated);
                }
            }
            accepted = accepted.saturating_add(1);
        }
        Ok((accepted, None))
    }

    /// Reads committed input bytes from the slave end into `out`.
    ///
    /// In canonical (`ICANON`) mode, returns at most one line/record up to the committed
    /// `'\n'`, `VEOL`, or `VEOF` boundary.
    /// Returns `Ok(0)` for EOF (triggered by `VEOF` or hangup when drained),
    /// `Err(Errno::Eagain)` when no bytes are currently ready and the master is still open.
    pub fn slave_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.termios.is_canonical() {
            if let Some(front_rem) = self.canon_lines.peek_mut() {
                if *front_rem == 0 {
                    let _ = self.canon_lines.pop();
                    return Ok(0);
                }
                let to_read = out.len().min(*front_rem);
                let target = out.get_mut(..to_read).ok_or(Errno::Einval)?;
                let n = self.input_queue.read_into(target);
                *front_rem = front_rem.saturating_sub(n);
                if *front_rem == 0 {
                    let _ = self.canon_lines.pop();
                }
                return Ok(n);
            }
            if !self.input_queue.is_empty() {
                let mut count = 0usize;
                for slot in out.iter_mut() {
                    let Some(b) = self.input_queue.pop() else {
                        break;
                    };
                    *slot = b;
                    count = count.saturating_add(1);
                    if b == b'\n' || self.termios.matches_cc(cc::VEOL, b) {
                        break;
                    }
                }
                return Ok(count);
            }
        } else if !self.input_queue.is_empty() {
            let n = self.input_queue.read_into(out);
            return Ok(n);
        }
        if self.eof_pending > 0 {
            self.eof_pending = self.eof_pending.saturating_sub(1);
            return Ok(0);
        }
        if self.hung_up {
            return Ok(0);
        }
        Err(Errno::Eagain)
    }

    /// Writes output bytes from the slave end through output post-processing (`OPOST`/`ONLCR`/`OCRNL`)
    /// into the master-readable output ring buffer.
    pub fn slave_write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if self.hung_up {
            return Err(Errno::Eio);
        }
        let mut written = 0usize;
        for &b in src {
            if !self.write_output_byte(b) {
                break;
            }
            written = written.saturating_add(1);
        }
        if written == 0 && !src.is_empty() {
            return Err(Errno::Eagain);
        }
        Ok(written)
    }

    /// Reads processed output (and echoed input) bytes from the master end into `out`.
    pub fn master_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        if !self.output_queue.is_empty() {
            return Ok(self.output_queue.read_into(out));
        }
        if !self.slave_open {
            return Ok(0);
        }
        Err(Errno::Eagain)
    }

    /// Checks all internal invariants of the TTY state machine.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.input_queue.verify_invariants()?;
        self.output_queue.verify_invariants()?;
        if self.canon_len > TTY_BUF_SIZE {
            return Err(Errno::Einval);
        }
        if self.hung_up && self.master_open {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Deterministically hashes the complete TTY state into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.termios.hash_state(hasher);
        self.winsize.hash_state(hasher);
        self.input_queue.hash_state(hasher);
        self.canon_lines.hash_state(hasher);
        self.output_queue.hash_state(hasher);
        hasher.write_u64(u64::try_from(self.canon_len).unwrap_or(0));
        if let Some(live) = self.canon_buf.get(..self.canon_len) {
            hasher.write_bytes(live);
        }
        hasher.write_u32(self.eof_pending);
        hasher.write_u32(u32::from(self.master_open));
        hasher.write_u32(u32::from(self.slave_open));
        hasher.write_u32(u32::from(self.hung_up));
    }

    const fn translate_input_byte(&self, byte: u8) -> Option<u8> {
        if byte == b'\r' {
            if (self.termios.c_iflag & iflag::IGNCR) != 0 {
                return None;
            }
            if (self.termios.c_iflag & iflag::ICRNL) != 0 {
                return Some(b'\n');
            }
        } else if byte == b'\n' && (self.termios.c_iflag & iflag::INLCR) != 0 {
            return Some(b'\r');
        }
        Some(byte)
    }

    fn match_signal(&self, byte: u8) -> Option<TtySignal> {
        if self.termios.matches_cc(cc::VINTR, byte) {
            Some(TtySignal::Interrupt)
        } else if self.termios.matches_cc(cc::VQUIT, byte) {
            Some(TtySignal::Quit)
        } else if self.termios.matches_cc(cc::VSUSP, byte) {
            Some(TtySignal::Suspend)
        } else {
            None
        }
    }

    fn handle_canonical_byte(&mut self, byte: u8) -> bool {
        if self.termios.matches_cc(cc::VERASE, byte) {
            if self.canon_len > 0 {
                self.canon_len = self.canon_len.saturating_sub(1);
                if self.termios.is_echo() && self.termios.is_echoe() {
                    let _ = self.output_queue.write_from(b"\x08 \x08");
                }
            }
            return true;
        }

        if self.termios.matches_cc(cc::VKILL, byte) {
            while self.canon_len > 0 {
                self.canon_len = self.canon_len.saturating_sub(1);
                if self.termios.is_echo() && self.termios.is_echoe() {
                    let _ = self.output_queue.write_from(b"\x08 \x08");
                }
            }
            return true;
        }

        if self.termios.matches_cc(cc::VEOF, byte) {
            if self.canon_len == 0 {
                if !self.canon_lines.push(0) {
                    self.eof_pending = self.eof_pending.saturating_add(1);
                }
            } else {
                if self.input_queue.available() < self.canon_len || self.canon_lines.is_full() {
                    return false;
                }
                let line_len = self.canon_len;
                self.flush_canon_to_input();
                let _ = self.canon_lines.push(line_len);
            }
            return true;
        }

        let is_eol = byte == b'\n' || self.termios.matches_cc(cc::VEOL, byte);
        if is_eol {
            let line_len = self.canon_len.saturating_add(1);
            if self.input_queue.available() < line_len || self.canon_lines.is_full() {
                return false;
            }
            self.flush_canon_to_input();
            let _ = self.input_queue.push(byte);
            let _ = self.canon_lines.push(line_len);
            if byte == b'\n' {
                if self.termios.is_echo() || self.termios.is_echonl() {
                    let _ = self.write_output_byte(b'\n');
                }
            } else if self.termios.is_echo() {
                let _ = self.write_output_byte(byte);
            }
            return true;
        }

        // Reserve 1 slot in the canonical buffer for a terminating '\n' / VEOL
        // so a full line never deadlocks against the 256-byte input_queue capacity.
        if self.canon_len >= TTY_BUF_SIZE.saturating_sub(1) {
            return false;
        }

        if let Some(slot) = self.canon_buf.get_mut(self.canon_len) {
            *slot = byte;
            self.canon_len = self.canon_len.saturating_add(1);
            if self.termios.is_echo() {
                let _ = self.write_output_byte(byte);
            }
            true
        } else {
            false
        }
    }

    fn flush_canon_to_input(&mut self) {
        let mut flushed = 0usize;
        for idx in 0..self.canon_len {
            let Some(&b) = self.canon_buf.get(idx) else {
                break;
            };
            if self.input_queue.push(b) {
                flushed = flushed.saturating_add(1);
            } else {
                break;
            }
        }
        if flushed == self.canon_len {
            self.canon_len = 0;
        } else if flushed > 0 {
            let remaining = self.canon_len.saturating_sub(flushed);
            self.canon_buf.copy_within(flushed..self.canon_len, 0);
            self.canon_len = remaining;
        }
    }

    fn echo_control_char(&mut self, byte: u8) {
        let caret_char = byte ^ 0x40;
        let _ = self.output_queue.write_from(&[b'^', caret_char]);
    }

    fn write_output_byte(&mut self, byte: u8) -> bool {
        if self.termios.is_opost() {
            if byte == b'\n' && (self.termios.c_oflag & oflag::ONLCR) != 0 {
                if self.output_queue.available() < 2 {
                    return false;
                }
                let _ = self.output_queue.push(b'\r');
                let _ = self.output_queue.push(b'\n');
                return true;
            }
            if byte == b'\r' && (self.termios.c_oflag & oflag::OCRNL) != 0 {
                return self.output_queue.push(b'\n');
            }
        }
        self.output_queue.push(byte)
    }
}

/// Fixed-capacity arena table managing up to [`MAX_TTYS`] concurrent [`Tty`] instances.
#[derive(Debug, Default)]
pub struct TtyTable {
    ttys: Arena<Tty, MAX_TTYS>,
}

impl TtyTable {
    /// Creates an empty `TtyTable`.
    #[must_use]
    pub const fn new() -> Self {
        Self { ttys: Arena::new() }
    }

    /// Allocates a new default [`Tty`] and returns its generational handle.
    pub fn allocate(&mut self) -> Result<TtyId, Errno> {
        self.ttys.insert(Tty::new())
    }

    /// Returns a shared reference to the [`Tty`] for `id`, if live.
    #[must_use]
    pub fn get(&self, id: TtyId) -> Option<&Tty> {
        self.ttys.get(id)
    }

    /// Returns a mutable reference to the [`Tty`] for `id`, if live.
    #[must_use]
    pub fn get_mut(&mut self, id: TtyId) -> Option<&mut Tty> {
        self.ttys.get_mut(id)
    }

    /// Removes and returns the [`Tty`] for `id`, invalidating stale handles.
    pub fn remove(&mut self, id: TtyId) -> Option<Tty> {
        self.ttys.remove(id)
    }

    /// Returns the number of live TTY instances.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ttys.len()
    }

    /// Returns `true` if no TTY instances are allocated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ttys.is_empty()
    }

    /// Checks invariants across all live TTY instances.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for (_id, tty) in self.ttys.iter() {
            tty.verify_invariants()?;
        }
        Ok(())
    }

    /// Deterministically hashes all live TTY instances in canonical slot-index order.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(u64::try_from(self.ttys.len()).unwrap_or(0));
        for (id, tty) in self.ttys.iter() {
            hasher.write_u32(id.index());
            hasher.write_u32(id.generation());
            tty.hash_state(hasher);
        }
    }
}

impl CharDevice for Tty {
    fn char_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        self.slave_read(out)
    }

    fn char_write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.slave_write(src)
    }

    fn poll_ready(&self) -> u32 {
        self.poll_slave()
    }

    fn ioctl_char(&mut self, request: u64, arg: IoctlArg) -> Result<IoctlResult, Errno> {
        self.ioctl(request, arg)
    }
}

impl ConsoleDevice for Tty {}

impl ferrux_traits::CharDevice for Tty {
    fn dev_id(&self) -> DevId {
        DevId::makedev(dev::TTYAUX_MAJOR, dev::CONSOLE_MINOR)
    }

    fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.slave_read(dst)
    }

    fn write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.slave_write(src)
    }

    fn poll_readiness(&self) -> PollFlags {
        PollFlags::from_bits_truncate(self.poll_slave())
    }
}

impl ferrux_traits::ConsoleDevice for Tty {
    fn write_console(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        self.slave_write(bytes)
    }

    fn flush_console(&mut self) -> Result<(), Errno> {
        Ok(())
    }
}

impl TtyDevice for Tty {
    fn termios(&self) -> Termios {
        Tty::termios(self)
    }

    fn set_termios(&mut self, termios: Termios) {
        Tty::set_termios(self, termios);
    }

    fn winsize(&self) -> WinSize {
        Tty::winsize(self)
    }

    fn set_winsize(&mut self, winsize: WinSize) {
        Tty::set_winsize(self, winsize);
    }

    fn is_hung_up(&self) -> bool {
        Tty::is_hung_up(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_device_read_write_and_poll_bits() -> Result<(), Errno> {
        let mut tty = Tty::new();
        assert!(ConsoleDevice::is_console_ready(&tty));
        assert_eq!(tty.poll_slave(), poll::POLLOUT);
        assert_eq!(ConsoleDevice::read_byte(&mut tty)?, None);

        let _ = tty.master_write(b"a\n")?;
        assert_ne!(tty.poll_slave() & poll::POLLIN, 0);
        assert_eq!(ConsoleDevice::read_byte(&mut tty)?, Some(b'a'));
        assert_eq!(ConsoleDevice::read_byte(&mut tty)?, Some(b'\n'));
        assert_eq!(ConsoleDevice::read_byte(&mut tty)?, None);

        ConsoleDevice::write_byte(&mut tty, b'Z')?;
        let mut out = [0u8; 8];
        let n = tty.master_read(&mut out)?;
        assert_eq!(out.get(..n), Some(b"a\r\nZ".as_slice()));
        Ok(())
    }

    #[test]
    fn makedev_matches_console_and_ptmx_constants() {
        assert_eq!(dev::makedev(dev::TTYAUX_MAJOR, dev::CONSOLE_MINOR), 0x0501);
        assert_eq!(dev::makedev(dev::TTYAUX_MAJOR, dev::PTMX_MINOR), 0x0502);
        assert_eq!(dev::makedev(dev::PTS_MAJOR, 0), 0x8800);
    }

    #[test]
    fn tty_device_trait_ioctl_and_hangup() -> Result<(), Errno> {
        let mut tty = Tty::new();
        let dev: &mut dyn TtyDevice = &mut tty;
        let ws = WinSize::new(42, 100);
        dev.set_winsize(ws);
        assert_eq!(
            dev.ioctl_char(ioctl::TIOCGWINSZ, IoctlArg::None)?,
            IoctlResult::WinSize(ws)
        );
        assert!(!dev.is_hung_up());
        tty.close_master();
        assert!(TtyDevice::is_hung_up(&tty));
        assert_ne!(tty.poll_ready() & poll::POLLHUP, 0);
        assert_eq!(tty.poll_ready() & poll::POLLOUT, 0);
        Ok(())
    }

    #[test]
    fn ferrux_traits_char_and_console_device_impl_on_tty() -> Result<(), Errno> {
        let mut tty = Tty::new();
        assert_eq!(
            ferrux_traits::CharDevice::dev_id(&tty),
            DevId::makedev(dev::TTYAUX_MAJOR, dev::CONSOLE_MINOR)
        );
        assert_eq!(
            ferrux_traits::CharDevice::poll_readiness(&tty),
            PollFlags::POLLOUT
        );
        let _ = tty.master_write(b"ok\n")?;
        assert!(ferrux_traits::CharDevice::poll_readiness(&tty).contains(PollFlags::POLLIN));
        let mut rx = [0u8; 8];
        let n = ferrux_traits::CharDevice::read(&mut tty, &mut rx)?;
        assert_eq!(rx.get(..n), Some(b"ok\n".as_slice()));
        let w = ferrux_traits::ConsoleDevice::write_console(&mut tty, b"hi")?;
        assert_eq!(w, 2);
        ferrux_traits::ConsoleDevice::flush_console(&mut tty)?;
        Ok(())
    }
}
