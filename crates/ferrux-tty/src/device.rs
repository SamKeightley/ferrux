//! Shared character-device, console, and line-discipline traits for Ferrux.
//!
//! Designed for binding `ferrux-tty`, `ferrux-pty`, and `ferrux-uart` to
//! `/dev/console` and `ferrux-vfs` character-device nodes without heap
//! allocation or `unsafe` code.

use crate::{IoctlArg, IoctlResult, Termios, WinSize};
use ferrux_types::Errno;

/// Linux character device major/minor identifiers for console and PTY nodes.
pub mod dev {
    /// Major number for `/dev/console` and `/dev/ptmx` (`TTYAUX_MAJOR`).
    pub const TTYAUX_MAJOR: u32 = 5;
    /// Minor number for `/dev/console`.
    pub const CONSOLE_MINOR: u32 = 1;
    /// Minor number for `/dev/ptmx`.
    pub const PTMX_MINOR: u32 = 2;
    /// Base major number for `/dev/pts/N` slave PTY nodes (`UNIX98_PTY_SLAVE_MAJOR`).
    pub const PTS_MAJOR: u32 = 136;

    /// Encodes a Linux `dev_t` from `(major, minor)` using standard bit layout.
    #[must_use]
    pub const fn makedev(major: u32, minor: u32) -> u64 {
        let maj = major as u64;
        let min = minor as u64;
        ((maj & 0xFFF) << 8) | (min & 0xFF) | ((min & !0xFF) << 12)
    }
}

/// Poll-compatible readiness and hangup flag bits matching Linux `poll.h`.
pub mod poll {
    /// Data is immediately available to read.
    pub const POLLIN: u32 = 0x0001;
    /// Device can accept at least one byte of output without blocking.
    pub const POLLOUT: u32 = 0x0004;
    /// Error condition (for example, latched UART overrun).
    pub const POLLERR: u32 = 0x0008;
    /// Peer hangup condition.
    pub const POLLHUP: u32 = 0x0010;
}

/// Non-blocking byte-stream character device interface for `ferrux-vfs` binding.
pub trait CharDevice {
    /// Reads up to `out.len()` bytes into `out`.
    ///
    /// Returns `Ok(0)` on EOF or empty `out`, or `Err(Errno::Eagain)` when no
    /// bytes are currently ready.
    fn char_read(&mut self, out: &mut [u8]) -> Result<usize, Errno>;

    /// Writes up to `src.len()` bytes from `src`.
    ///
    /// Returns `Err(Errno::Eagain)` when `src` is non-empty and the device
    /// cannot accept any bytes yet.
    fn char_write(&mut self, src: &[u8]) -> Result<usize, Errno>;

    /// Returns a bitmask of [`poll`] readiness and hangup flags.
    fn poll_ready(&self) -> u32;

    /// Handles a character-device ioctl request.
    ///
    /// Defaults to `Err(Errno::Enotty)` for devices without TTY ioctl support.
    fn ioctl_char(&mut self, _request: u64, _arg: IoctlArg) -> Result<IoctlResult, Errno> {
        Err(Errno::Enotty)
    }
}

/// Kernel `/dev/console`-ready interface extending [`CharDevice`].
pub trait ConsoleDevice: CharDevice {
    /// Writes a single byte to the console.
    fn write_byte(&mut self, byte: u8) -> Result<(), Errno> {
        let written = self.char_write(core::slice::from_ref(&byte))?;
        if written == 0 {
            Err(Errno::Eagain)
        } else {
            Ok(())
        }
    }

    /// Reads a single byte from the console, returning `Ok(None)` when none is ready.
    fn read_byte(&mut self) -> Result<Option<u8>, Errno> {
        let mut byte = [0u8; 1];
        match self.char_read(&mut byte) {
            Ok(0) | Err(Errno::Eagain) => Ok(None),
            Ok(_) => Ok(byte.first().copied()),
            Err(err) => Err(err),
        }
    }

    /// Returns `true` when the console can accept output without blocking.
    fn is_console_ready(&self) -> bool {
        (self.poll_ready() & poll::POLLOUT) != 0
    }

    /// Flushes any buffered console output.
    fn flush(&mut self) -> Result<(), Errno> {
        Ok(())
    }
}

/// Line-disciplined terminal interface shared by TTY and PTY endpoints.
pub trait TtyDevice: CharDevice {
    /// Returns the current [`Termios`] attributes.
    fn termios(&self) -> Termios;

    /// Replaces the current [`Termios`] attributes.
    fn set_termios(&mut self, termios: Termios);

    /// Returns the current terminal [`WinSize`].
    fn winsize(&self) -> WinSize;

    /// Updates the current terminal [`WinSize`].
    fn set_winsize(&mut self, winsize: WinSize);

    /// Returns `true` if the peer end has hung up.
    fn is_hung_up(&self) -> bool;
}
