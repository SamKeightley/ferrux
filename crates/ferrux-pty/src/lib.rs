#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, `#![no_std]`, zero-unsafe PTY master/slave multiplexer model
//! (`/dev/ptmx` + `/dev/pts/N`).
//!
//! Features:
//! - Fixed-capacity pair allocation and release with generational handles.
//! - Lock state (`TIOCSPTLCK`), PTY index query (`TIOCGPTN`), and window size
//!   (`TIOCGWINSZ` / `TIOCSWINSZ`) management.
//! - Bidirectional bounded ring buffers between master and slave with canonical
//!   (`ICANON`), `ECHO`, `ICRNL`, `ONLCR`, and `OCRNL` line discipline flags.
//! - Peer-close semantics (`EIO`/`EOF` and hangup flags) and a deterministic
//!   [`PtyMux::hash_state`] helper using [`DeterministicHasher`].

pub use ferrux_tty::{CharDevice, ConsoleDevice, TtyDevice};

use ferrux_tty::{IoctlArg, IoctlResult, Termios, WinSize, iflag, lflag, oflag};
use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of concurrent PTY pairs managed by [`PtyMux`].
pub const MAX_PTYS: usize = 16;

/// Capacity in bytes of each bounded ring buffer and canonical line buffer.
/// Must be a non-zero power of two.
pub const PTY_BUF_SIZE: usize = 256;

/// Bitmask for wrapping indices within [`PTY_BUF_SIZE`].
const PTY_BUF_MASK: usize = PTY_BUF_SIZE.saturating_sub(1);

/// Default terminal row count for a newly allocated PTY.
pub const DEFAULT_ROWS: u16 = 24;

/// Default terminal column count for a newly allocated PTY.
pub const DEFAULT_COLS: u16 = 80;

/// Control character defaults used by the canonical line discipline.
pub const CHAR_EOF: u8 = 0x04;
pub const CHAR_BS: u8 = 0x08;
pub const CHAR_DEL: u8 = 0x7F;
pub const CHAR_LF: u8 = b'\n';
pub const CHAR_CR: u8 = b'\r';

/// Linux UAPI PTY ioctl request codes (`include/uapi/asm-generic/ioctls.h`).
pub mod ioctl {
    /// Get current terminal window size (`struct winsize`).
    pub const TIOCGWINSZ: u64 = 0x5413;
    /// Set current terminal window size (`struct winsize`).
    pub const TIOCSWINSZ: u64 = 0x5414;
    /// Query bytes immediately available to read.
    pub const FIONREAD: u64 = 0x541B;
    /// Get PTY number `N` for `/dev/pts/N` (`_IOR('T', 0x30, unsigned int)`).
    pub const TIOCGPTN: u64 = 0x8004_5430;
    /// Set/clear PTY lock state (`_IOW('T', 0x31, int)`).
    pub const TIOCSPTLCK: u64 = 0x4004_5431;
}

/// Poll-compatible readiness and hangup flag bits.
pub mod poll {
    pub const POLLIN: u32 = 0x0001;
    pub const POLLOUT: u32 = 0x0004;
    pub const POLLERR: u32 = 0x0008;
    pub const POLLHUP: u32 = 0x0010;
}

/// Line discipline flag bits for [`LineDiscipline`].
pub mod ldisc_flags {
    /// Enable canonical (line-buffered) input processing.
    pub const ICANON: u32 = 0x0001;
    /// Echo master input back to the master read buffer.
    pub const ECHO: u32 = 0x0002;
    /// Map carriage return (`\r`) to newline (`\n`) on input.
    pub const ICRNL: u32 = 0x0004;
    /// Map newline (`\n`) to CR-NL (`\r\n`) on output.
    pub const ONLCR: u32 = 0x0008;
    /// Map carriage return (`\r`) to newline (`\n`) on output.
    pub const OCRNL: u32 = 0x0010;
}

/// Generational handle identifying an allocated PTY pair.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PtyHandle {
    /// PTY slave index `N` corresponding to `/dev/pts/N`.
    pub ptn: u32,
    /// Generation counter incremented on every slot allocation.
    pub generation: u32,
}

/// Linux UAPI `struct winsize` representation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

impl Default for Winsize {
    fn default() -> Self {
        Self {
            ws_row: DEFAULT_ROWS,
            ws_col: DEFAULT_COLS,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

/// Basic canonical, echo, and CR-NL line discipline configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LineDiscipline {
    pub icanon: bool,
    pub echo: bool,
    pub icrnl: bool,
    pub onlcr: bool,
    pub ocrnl: bool,
}

impl LineDiscipline {
    /// Constructs a [`LineDiscipline`] from [`ldisc_flags`] bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            icanon: (bits & ldisc_flags::ICANON) != 0,
            echo: (bits & ldisc_flags::ECHO) != 0,
            icrnl: (bits & ldisc_flags::ICRNL) != 0,
            onlcr: (bits & ldisc_flags::ONLCR) != 0,
            ocrnl: (bits & ldisc_flags::OCRNL) != 0,
        }
    }

    /// Encodes the configuration into [`ldisc_flags`] bits.
    #[must_use]
    pub const fn to_bits(self) -> u32 {
        let mut bits = 0u32;
        if self.icanon {
            bits |= ldisc_flags::ICANON;
        }
        if self.echo {
            bits |= ldisc_flags::ECHO;
        }
        if self.icrnl {
            bits |= ldisc_flags::ICRNL;
        }
        if self.onlcr {
            bits |= ldisc_flags::ONLCR;
        }
        if self.ocrnl {
            bits |= ldisc_flags::OCRNL;
        }
        bits
    }

    /// Returns a raw (non-canonical, no echo, no CR-NL translation) configuration.
    #[must_use]
    pub const fn raw() -> Self {
        Self {
            icanon: false,
            echo: false,
            icrnl: false,
            onlcr: false,
            ocrnl: false,
        }
    }
}

impl Default for LineDiscipline {
    fn default() -> Self {
        Self {
            icanon: true,
            echo: true,
            icrnl: true,
            onlcr: true,
            ocrnl: false,
        }
    }
}

/// Fixed-capacity FIFO byte ring buffer with zero heap allocation.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct RingBuf {
    buf: [u8; PTY_BUF_SIZE],
    head: usize,
    len: usize,
}

impl RingBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; PTY_BUF_SIZE],
            head: 0,
            len: 0,
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn is_full(&self) -> bool {
        self.len >= PTY_BUF_SIZE
    }

    const fn free_space(&self) -> usize {
        PTY_BUF_SIZE.saturating_sub(self.len)
    }

    fn push(&mut self, byte: u8) -> bool {
        if self.is_full() {
            return false;
        }
        let tail = self.head.wrapping_add(self.len) & PTY_BUF_MASK;
        if let Some(slot) = self.buf.get_mut(tail) {
            *slot = byte;
            self.len = self.len.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.is_empty() {
            return None;
        }
        let byte = self.buf.get(self.head).copied()?;
        self.head = self.head.wrapping_add(1) & PTY_BUF_MASK;
        self.len = self.len.saturating_sub(1);
        Some(byte)
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.buf = [0u8; PTY_BUF_SIZE];
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut i = 0usize;
        while i < self.len {
            let idx = self.head.wrapping_add(i) & PTY_BUF_MASK;
            if let Some(byte) = self.buf.get(idx) {
                hasher.write_bytes(&[*byte]);
            }
            i = i.saturating_add(1);
        }
    }
}

/// Fixed-capacity canonical line staging buffer.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct LineBuf {
    buf: [u8; PTY_BUF_SIZE],
    len: usize,
}

impl LineBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; PTY_BUF_SIZE],
            len: 0,
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, byte: u8) -> bool {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = byte;
            self.len = self.len.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let new_len = self.len.saturating_sub(1);
        let byte = self.buf.get(new_len).copied()?;
        self.len = new_len;
        Some(byte)
    }

    fn clear(&mut self) {
        self.len = 0;
        self.buf = [0u8; PTY_BUF_SIZE];
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        if let Some(slice) = self.buf.get(..self.len) {
            hasher.write_bytes(slice);
        }
    }
}

/// Internal state for one PTY master/slave pair slot.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct PtyPair {
    allocated: bool,
    generation: u32,
    locked: bool,
    master_open: bool,
    slave_open: bool,
    master_hup: bool,
    slave_hup: bool,
    winsize: Winsize,
    ldisc: LineDiscipline,
    /// Bytes ready to be read by the slave side.
    slave_in: RingBuf,
    /// Bytes ready to be read by the master side (slave writes + echoed input).
    master_in: RingBuf,
    /// Partial line staged while `ldisc.icanon` is enabled.
    line_buf: LineBuf,
}

impl PtyPair {
    const fn empty() -> Self {
        Self {
            allocated: false,
            generation: 0,
            locked: true,
            master_open: false,
            slave_open: false,
            master_hup: false,
            slave_hup: false,
            winsize: Winsize {
                ws_row: DEFAULT_ROWS,
                ws_col: DEFAULT_COLS,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
            ldisc: LineDiscipline {
                icanon: true,
                echo: true,
                icrnl: true,
                onlcr: true,
                ocrnl: false,
            },
            slave_in: RingBuf::new(),
            master_in: RingBuf::new(),
            line_buf: LineBuf::new(),
        }
    }

    fn activate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.allocated = true;
        self.locked = true;
        self.master_open = true;
        self.slave_open = false;
        self.master_hup = false;
        self.slave_hup = false;
        self.winsize = Winsize::default();
        self.ldisc = LineDiscipline::default();
        self.slave_in.clear();
        self.master_in.clear();
        self.line_buf.clear();
    }

    fn reset_free(&mut self) {
        self.allocated = false;
        self.locked = true;
        self.master_open = false;
        self.slave_open = false;
        self.master_hup = false;
        self.slave_hup = false;
        self.slave_in.clear();
        self.master_in.clear();
        self.line_buf.clear();
    }

    /// Emits a single byte into `master_in`, applying output CR-NL mapping.
    fn emit_to_master(&mut self, byte: u8) -> usize {
        if self.ldisc.onlcr && byte == CHAR_LF {
            if self.master_in.free_space() < 2 {
                return 0;
            }
            let _ = self.master_in.push(CHAR_CR);
            let _ = self.master_in.push(CHAR_LF);
            return 1;
        }
        let mapped = if self.ldisc.ocrnl && byte == CHAR_CR {
            CHAR_LF
        } else {
            byte
        };
        usize::from(self.master_in.push(mapped))
    }

    /// Flushes `line_buf` into `slave_in`. Returns `true` if all bytes fit.
    fn flush_line(&mut self) -> bool {
        if self.slave_in.free_space() < self.line_buf.len() {
            return false;
        }
        let mut i = 0usize;
        while i < self.line_buf.len() {
            if let Some(byte) = self.line_buf.buf.get(i).copied() {
                let _ = self.slave_in.push(byte);
            }
            i = i.saturating_add(1);
        }
        self.line_buf.clear();
        true
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::from(self.allocated));
        hasher.write_u32(self.generation);
        hasher.write_u32(u32::from(self.locked));
        hasher.write_u32(u32::from(self.master_open));
        hasher.write_u32(u32::from(self.slave_open));
        hasher.write_u32(u32::from(self.master_hup));
        hasher.write_u32(u32::from(self.slave_hup));
        hasher.write_u32(u32::from(self.winsize.ws_row));
        hasher.write_u32(u32::from(self.winsize.ws_col));
        hasher.write_u32(u32::from(self.winsize.ws_xpixel));
        hasher.write_u32(u32::from(self.winsize.ws_ypixel));
        hasher.write_u32(self.ldisc.to_bits());
        self.slave_in.hash_into(hasher);
        self.master_in.hash_into(hasher);
        self.line_buf.hash_into(hasher);
    }
}

/// Deterministic, fixed-capacity PTY multiplexer (`/dev/ptmx` + `/dev/pts/N`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyMux {
    slots: [PtyPair; MAX_PTYS],
    active_count: usize,
}

impl Default for PtyMux {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyMux {
    /// Creates an empty PTY multiplexer with all [`MAX_PTYS`] slots free.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [PtyPair::empty(); MAX_PTYS],
            active_count: 0,
        }
    }

    /// Returns the number of currently allocated PTY pairs.
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Allocates a new locked PTY pair (analogous to opening `/dev/ptmx`).
    ///
    /// Returns [`Errno::Enfile`] when all [`MAX_PTYS`] slots are occupied.
    pub fn alloc(&mut self) -> Result<PtyHandle, Errno> {
        let mut idx = 0usize;
        while idx < MAX_PTYS {
            if let Some(slot) = self.slots.get_mut(idx)
                && !slot.allocated
            {
                slot.activate();
                self.active_count = self.active_count.saturating_add(1);
                let ptn = u32::try_from(idx).map_err(|_| Errno::Eoverflow)?;
                return Ok(PtyHandle {
                    ptn,
                    generation: slot.generation,
                });
            }
            idx = idx.saturating_add(1);
        }
        Err(Errno::Enfile)
    }

    /// Releases an allocated PTY pair immediately back to the free pool.
    pub fn release(&mut self, handle: PtyHandle) -> Result<(), Errno> {
        let slot = self.slot_mut(handle)?;
        slot.reset_free();
        self.active_count = self.active_count.saturating_sub(1);
        Ok(())
    }

    /// Returns the PTY index `N` for `/dev/pts/N` (`TIOCGPTN`).
    pub fn get_ptn(&self, handle: PtyHandle) -> Result<u32, Errno> {
        let _ = self.slot(handle)?;
        Ok(handle.ptn)
    }

    /// Queries whether the PTY slave side is currently locked.
    pub fn is_locked(&self, handle: PtyHandle) -> Result<bool, Errno> {
        Ok(self.slot(handle)?.locked)
    }

    /// Sets or clears the PTY slave lock (`TIOCSPTLCK`).
    pub fn set_locked(&mut self, handle: PtyHandle, locked: bool) -> Result<(), Errno> {
        self.slot_mut(handle)?.locked = locked;
        Ok(())
    }

    /// Opens the slave side (`/dev/pts/N`) of an unlocked PTY pair.
    ///
    /// Returns [`Errno::Eio`] if the PTY is locked or the master has closed.
    pub fn open_slave(&mut self, handle: PtyHandle) -> Result<(), Errno> {
        let slot = self.slot_mut(handle)?;
        if slot.locked || !slot.master_open {
            return Err(Errno::Eio);
        }
        slot.slave_open = true;
        slot.master_hup = false;
        Ok(())
    }

    /// Closes the master end of a PTY pair, raising hangup on the slave.
    ///
    /// If the slave is also closed, the slot is automatically released.
    pub fn close_master(&mut self, handle: PtyHandle) -> Result<(), Errno> {
        let should_release = {
            let slot = self.slot_mut(handle)?;
            if !slot.master_open {
                return Err(Errno::Ebadf);
            }
            slot.master_open = false;
            slot.slave_hup = true;
            if !slot.slave_open {
                slot.reset_free();
                true
            } else {
                false
            }
        };
        if should_release {
            self.active_count = self.active_count.saturating_sub(1);
        }
        Ok(())
    }

    /// Closes the slave end of a PTY pair, raising hangup on the master.
    ///
    /// If the master is also closed, the slot is automatically released.
    pub fn close_slave(&mut self, handle: PtyHandle) -> Result<(), Errno> {
        let should_release = {
            let slot = self.slot_mut(handle)?;
            if !slot.slave_open {
                return Err(Errno::Ebadf);
            }
            slot.slave_open = false;
            slot.master_hup = true;
            if !slot.master_open {
                slot.reset_free();
                true
            } else {
                false
            }
        };
        if should_release {
            self.active_count = self.active_count.saturating_sub(1);
        }
        Ok(())
    }

    /// Gets the terminal window size (`TIOCGWINSZ`).
    pub fn get_winsize(&self, handle: PtyHandle) -> Result<Winsize, Errno> {
        Ok(self.slot(handle)?.winsize)
    }

    /// Sets the terminal window size (`TIOCSWINSZ`).
    pub fn set_winsize(&mut self, handle: PtyHandle, ws: Winsize) -> Result<(), Errno> {
        self.slot_mut(handle)?.winsize = ws;
        Ok(())
    }

    /// Gets the current line discipline flags.
    pub fn get_ldisc(&self, handle: PtyHandle) -> Result<LineDiscipline, Errno> {
        Ok(self.slot(handle)?.ldisc)
    }

    /// Sets the current line discipline flags.
    pub fn set_ldisc(&mut self, handle: PtyHandle, ldisc: LineDiscipline) -> Result<(), Errno> {
        self.slot_mut(handle)?.ldisc = ldisc;
        Ok(())
    }

    /// Handles scalar PTY ioctls (`TIOCGPTN`, `TIOCSPTLCK`, `FIONREAD`).
    pub fn ioctl_scalar(&mut self, handle: PtyHandle, req: u64, arg: u64) -> Result<u64, Errno> {
        match req {
            ioctl::TIOCGPTN => Ok(u64::from(self.get_ptn(handle)?)),
            ioctl::TIOCSPTLCK => {
                self.set_locked(handle, arg != 0)?;
                Ok(0)
            }
            ioctl::FIONREAD => {
                let slot = self.slot(handle)?;
                Ok(slot.slave_in.len() as u64)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Writes bytes from the master end into the slave input pipeline.
    ///
    /// Returns [`Errno::Eio`] if the peer slave is closed, or [`Errno::Eagain`]
    /// if no bytes could be accepted because the destination buffer is full.
    pub fn write_master(&mut self, handle: PtyHandle, data: &[u8]) -> Result<usize, Errno> {
        let slot = self.slot_mut(handle)?;
        if !slot.master_open {
            return Err(Errno::Ebadf);
        }
        if !slot.slave_open {
            return Err(Errno::Eio);
        }
        if data.is_empty() {
            return Ok(0);
        }

        let mut written = 0usize;
        for &raw_byte in data {
            let byte = if slot.ldisc.icrnl && raw_byte == CHAR_CR {
                CHAR_LF
            } else {
                raw_byte
            };

            if slot.ldisc.icanon {
                if byte == CHAR_BS || byte == CHAR_DEL {
                    if slot.line_buf.pop().is_some() && slot.ldisc.echo {
                        let _ = slot.master_in.push(CHAR_BS);
                        let _ = slot.master_in.push(b' ');
                        let _ = slot.master_in.push(CHAR_BS);
                    }
                    written = written.saturating_add(1);
                    continue;
                }
                if byte == CHAR_EOF {
                    if !slot.flush_line() {
                        break;
                    }
                    written = written.saturating_add(1);
                    continue;
                }
                if slot.line_buf.len() >= PTY_BUF_SIZE {
                    break;
                }
                let _ = slot.line_buf.push(byte);
                if slot.ldisc.echo {
                    let _ = slot.emit_to_master(byte);
                }
                written = written.saturating_add(1);
                if byte == CHAR_LF {
                    let _ = slot.flush_line();
                }
            } else {
                if !slot.slave_in.push(byte) {
                    break;
                }
                if slot.ldisc.echo {
                    let _ = slot.emit_to_master(byte);
                }
                written = written.saturating_add(1);
            }
        }

        if written == 0 {
            Err(Errno::Eagain)
        } else {
            Ok(written)
        }
    }

    /// Reads bytes on the slave end from the slave input ring buffer.
    ///
    /// Returns `Ok(0)` (EOF) when the master has closed and the buffer is empty.
    pub fn read_slave(&mut self, handle: PtyHandle, out: &mut [u8]) -> Result<usize, Errno> {
        let slot = self.slot_mut(handle)?;
        if !slot.slave_open {
            return Err(Errno::Ebadf);
        }
        if out.is_empty() {
            return Ok(0);
        }

        let mut read = 0usize;
        for dst in out.iter_mut() {
            match slot.slave_in.pop() {
                Some(byte) => {
                    *dst = byte;
                    read = read.saturating_add(1);
                }
                None => break,
            }
        }

        if read == 0 {
            if !slot.master_open {
                Ok(0)
            } else {
                Err(Errno::Eagain)
            }
        } else {
            Ok(read)
        }
    }

    /// Writes bytes from the slave end into the master input ring buffer.
    ///
    /// Applies `ONLCR` / `OCRNL` output flags. Returns [`Errno::Eio`] if the
    /// master end has closed.
    pub fn write_slave(&mut self, handle: PtyHandle, data: &[u8]) -> Result<usize, Errno> {
        let slot = self.slot_mut(handle)?;
        if !slot.slave_open {
            return Err(Errno::Ebadf);
        }
        if !slot.master_open {
            return Err(Errno::Eio);
        }
        if data.is_empty() {
            return Ok(0);
        }

        let mut written = 0usize;
        for &byte in data {
            if slot.emit_to_master(byte) == 0 {
                break;
            }
            written = written.saturating_add(1);
        }

        if written == 0 {
            Err(Errno::Eagain)
        } else {
            Ok(written)
        }
    }

    /// Reads bytes on the master end from the master input ring buffer.
    ///
    /// Returns [`Errno::Eio`] when the slave end has closed and no buffered
    /// bytes remain.
    pub fn read_master(&mut self, handle: PtyHandle, out: &mut [u8]) -> Result<usize, Errno> {
        let slot = self.slot_mut(handle)?;
        if !slot.master_open {
            return Err(Errno::Ebadf);
        }
        if out.is_empty() {
            return Ok(0);
        }

        let mut read = 0usize;
        for dst in out.iter_mut() {
            match slot.master_in.pop() {
                Some(byte) => {
                    *dst = byte;
                    read = read.saturating_add(1);
                }
                None => break,
            }
        }

        if read == 0 {
            if !slot.slave_open {
                Err(Errno::Eio)
            } else {
                Err(Errno::Eagain)
            }
        } else {
            Ok(read)
        }
    }

    /// Returns poll readiness/hangup flags for the master side.
    pub fn poll_master(&self, handle: PtyHandle) -> Result<u32, Errno> {
        let slot = self.slot(handle)?;
        let mut flags = 0u32;
        if !slot.master_in.is_empty() {
            flags |= poll::POLLIN;
        }
        if slot.slave_open && (!slot.slave_in.is_full() || slot.ldisc.icanon) {
            flags |= poll::POLLOUT;
        }
        if slot.master_hup {
            flags |= poll::POLLHUP;
        }
        Ok(flags)
    }

    /// Returns poll readiness/hangup flags for the slave side.
    pub fn poll_slave(&self, handle: PtyHandle) -> Result<u32, Errno> {
        let slot = self.slot(handle)?;
        let mut flags = 0u32;
        if !slot.slave_in.is_empty() {
            flags |= poll::POLLIN;
        }
        if slot.master_open && !slot.master_in.is_full() {
            flags |= poll::POLLOUT;
        }
        if slot.slave_hup {
            flags |= poll::POLLHUP;
        }
        Ok(flags)
    }

    /// Computes a deterministic 64-bit hash over the entire multiplexer state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.active_count as u64);
        let mut idx = 0usize;
        while idx < MAX_PTYS {
            if let Some(slot) = self.slots.get(idx) {
                slot.hash_into(&mut hasher);
            }
            idx = idx.saturating_add(1);
        }
        hasher.finish()
    }

    fn slot(&self, handle: PtyHandle) -> Result<&PtyPair, Errno> {
        let idx = usize::try_from(handle.ptn).map_err(|_| Errno::Ebadf)?;
        let slot = self.slots.get(idx).ok_or(Errno::Ebadf)?;
        if !slot.allocated || slot.generation != handle.generation {
            return Err(Errno::Ebadf);
        }
        Ok(slot)
    }

    fn slot_mut(&mut self, handle: PtyHandle) -> Result<&mut PtyPair, Errno> {
        let idx = usize::try_from(handle.ptn).map_err(|_| Errno::Ebadf)?;
        let slot = self.slots.get_mut(idx).ok_or(Errno::Ebadf)?;
        if !slot.allocated || slot.generation != handle.generation {
            return Err(Errno::Ebadf);
        }
        Ok(slot)
    }
}

impl From<Winsize> for WinSize {
    fn from(ws: Winsize) -> Self {
        Self {
            ws_row: ws.ws_row,
            ws_col: ws.ws_col,
            ws_xpixel: ws.ws_xpixel,
            ws_ypixel: ws.ws_ypixel,
        }
    }
}

impl From<WinSize> for Winsize {
    fn from(ws: WinSize) -> Self {
        Self {
            ws_row: ws.ws_row,
            ws_col: ws.ws_col,
            ws_xpixel: ws.ws_xpixel,
            ws_ypixel: ws.ws_ypixel,
        }
    }
}

impl From<LineDiscipline> for Termios {
    fn from(ld: LineDiscipline) -> Self {
        let mut t = Self::sane();
        if ld.icanon {
            t.c_lflag |= lflag::ICANON;
        } else {
            t.c_lflag &= !lflag::ICANON;
        }
        if ld.echo {
            t.c_lflag |= lflag::ECHO;
        } else {
            t.c_lflag &= !lflag::ECHO;
        }
        if ld.icrnl {
            t.c_iflag |= iflag::ICRNL;
        } else {
            t.c_iflag &= !iflag::ICRNL;
        }
        if ld.onlcr {
            t.c_oflag |= oflag::ONLCR | oflag::OPOST;
        } else {
            t.c_oflag &= !oflag::ONLCR;
        }
        if ld.ocrnl {
            t.c_oflag |= oflag::OCRNL | oflag::OPOST;
        } else {
            t.c_oflag &= !oflag::OCRNL;
        }
        t
    }
}

impl From<Termios> for LineDiscipline {
    fn from(t: Termios) -> Self {
        let opost = t.is_opost();
        Self {
            icanon: t.is_canonical(),
            echo: t.is_echo(),
            icrnl: (t.c_iflag & iflag::ICRNL) != 0,
            onlcr: opost && (t.c_oflag & oflag::ONLCR) != 0,
            ocrnl: opost && (t.c_oflag & oflag::OCRNL) != 0,
        }
    }
}

impl PtyMux {
    /// Returns a [`CharDevice`] / [`TtyDevice`] adapter for the master side (`/dev/ptmx`).
    pub fn master(&mut self, handle: PtyHandle) -> PtyMaster<'_> {
        PtyMaster { mux: self, handle }
    }

    /// Returns a [`CharDevice`] / [`ConsoleDevice`] / [`TtyDevice`] adapter for the slave side (`/dev/pts/N`).
    pub fn slave(&mut self, handle: PtyHandle) -> PtySlave<'_> {
        PtySlave { mux: self, handle }
    }

    fn handle_tty_ioctl(
        &mut self,
        handle: PtyHandle,
        request: u64,
        arg: IoctlArg,
    ) -> Result<IoctlResult, Errno> {
        match request {
            ferrux_tty::ioctl::TCGETS => Ok(IoctlResult::Termios(self.get_ldisc(handle)?.into())),
            ferrux_tty::ioctl::TCSETS => match arg {
                IoctlArg::Termios(t) => {
                    self.set_ldisc(handle, t.into())?;
                    Ok(IoctlResult::Ok)
                }
                _ => Err(Errno::Einval),
            },
            ioctl::TIOCGWINSZ => Ok(IoctlResult::WinSize(self.get_winsize(handle)?.into())),
            ioctl::TIOCSWINSZ => match arg {
                IoctlArg::WinSize(ws) => {
                    self.set_winsize(handle, ws.into())?;
                    Ok(IoctlResult::Ok)
                }
                _ => Err(Errno::Einval),
            },
            ioctl::FIONREAD => {
                let bytes = self.ioctl_scalar(handle, ioctl::FIONREAD, 0)?;
                let n = u32::try_from(bytes).map_err(|_| Errno::Eoverflow)?;
                Ok(IoctlResult::ReadableBytes(n))
            }
            _ => Err(Errno::Enotty),
        }
    }
}

/// Borrowed master-end adapter for a [`PtyPair`] inside [`PtyMux`].
#[derive(Debug)]
pub struct PtyMaster<'a> {
    mux: &'a mut PtyMux,
    handle: PtyHandle,
}

impl PtyMaster<'_> {
    /// Returns the underlying [`PtyHandle`].
    #[must_use]
    pub const fn handle(&self) -> PtyHandle {
        self.handle
    }
}

impl CharDevice for PtyMaster<'_> {
    fn char_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        self.mux.read_master(self.handle, out)
    }

    fn char_write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.mux.write_master(self.handle, src)
    }

    fn poll_ready(&self) -> u32 {
        self.mux.poll_master(self.handle).unwrap_or(poll::POLLERR)
    }

    fn ioctl_char(&mut self, request: u64, arg: IoctlArg) -> Result<IoctlResult, Errno> {
        self.mux.handle_tty_ioctl(self.handle, request, arg)
    }
}

impl TtyDevice for PtyMaster<'_> {
    fn termios(&self) -> Termios {
        self.mux
            .get_ldisc(self.handle)
            .map(Termios::from)
            .unwrap_or_else(|_| Termios::sane())
    }

    fn set_termios(&mut self, termios: Termios) {
        let _ = self.mux.set_ldisc(self.handle, termios.into());
    }

    fn winsize(&self) -> WinSize {
        self.mux
            .get_winsize(self.handle)
            .map(WinSize::from)
            .unwrap_or_default()
    }

    fn set_winsize(&mut self, winsize: WinSize) {
        let _ = self.mux.set_winsize(self.handle, winsize.into());
    }

    fn is_hung_up(&self) -> bool {
        self.mux
            .poll_master(self.handle)
            .map(|flags| (flags & poll::POLLHUP) != 0)
            .unwrap_or(true)
    }
}

/// Borrowed slave-end adapter for a [`PtyPair`] inside [`PtyMux`].
///
/// Implements [`ConsoleDevice`] so a `/dev/pts/N` slave can bind directly to
/// console and `ferrux-vfs` character-device interfaces.
#[derive(Debug)]
pub struct PtySlave<'a> {
    mux: &'a mut PtyMux,
    handle: PtyHandle,
}

impl PtySlave<'_> {
    /// Returns the underlying [`PtyHandle`].
    #[must_use]
    pub const fn handle(&self) -> PtyHandle {
        self.handle
    }
}

impl CharDevice for PtySlave<'_> {
    fn char_read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        self.mux.read_slave(self.handle, out)
    }

    fn char_write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.mux.write_slave(self.handle, src)
    }

    fn poll_ready(&self) -> u32 {
        self.mux.poll_slave(self.handle).unwrap_or(poll::POLLERR)
    }

    fn ioctl_char(&mut self, request: u64, arg: IoctlArg) -> Result<IoctlResult, Errno> {
        self.mux.handle_tty_ioctl(self.handle, request, arg)
    }
}

impl ConsoleDevice for PtySlave<'_> {}

impl TtyDevice for PtySlave<'_> {
    fn termios(&self) -> Termios {
        self.mux
            .get_ldisc(self.handle)
            .map(Termios::from)
            .unwrap_or_else(|_| Termios::sane())
    }

    fn set_termios(&mut self, termios: Termios) {
        let _ = self.mux.set_ldisc(self.handle, termios.into());
    }

    fn winsize(&self) -> WinSize {
        self.mux
            .get_winsize(self.handle)
            .map(WinSize::from)
            .unwrap_or_default()
    }

    fn set_winsize(&mut self, winsize: WinSize) {
        let _ = self.mux.set_winsize(self.handle, winsize.into());
    }

    fn is_hung_up(&self) -> bool {
        self.mux
            .poll_slave(self.handle)
            .map(|flags| (flags & poll::POLLHUP) != 0)
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winsize_and_ldisc_convert_roundtrip() {
        let ws = Winsize {
            ws_row: 30,
            ws_col: 100,
            ws_xpixel: 800,
            ws_ypixel: 600,
        };
        let tty_ws: WinSize = ws.into();
        assert_eq!(Winsize::from(tty_ws), ws);

        let raw = LineDiscipline::raw();
        let t_raw: Termios = raw.into();
        assert_eq!(LineDiscipline::from(t_raw), raw);

        let sane = LineDiscipline::default();
        let t_sane: Termios = sane.into();
        assert_eq!(LineDiscipline::from(t_sane), sane);
    }

    #[test]
    fn stale_handle_poll_reports_pollerr_and_hung_up() -> Result<(), Errno> {
        let mut mux = PtyMux::new();
        let h = mux.alloc()?;
        mux.release(h)?;
        let master = mux.master(h);
        assert_eq!(master.poll_ready(), poll::POLLERR);
        assert!(master.is_hung_up());
        Ok(())
    }
}
