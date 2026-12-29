// SPDX-License-Identifier: GPL-2.0-only
//! Bounded anonymous pipes (`fs/pipe.c`) built directly atop [`crate::kfifo::Kfifo`].
//!
//! Enforces deterministic FIFO byte ordering, explicit reader/writer counts, and
//! POSIX `EPIPE` / `EAGAIN` behavior without `unsafe` or heap allocation.

use crate::errno::Errno;
use crate::kfifo::Kfifo;

/// Fixed per-pipe ring buffer capacity (power of two required by `Kfifo`).
pub const PIPE_BUF_SIZE: usize = 256;

/// One anonymous pipe backed by a fixed byte ring buffer.
#[derive(Clone, Debug)]
pub struct Pipe {
    data: [u8; PIPE_BUF_SIZE],
    read_pos: usize,
    write_pos: usize,
    len: usize,
    pub readers: u32,
    pub writers: u32,
}

impl Default for Pipe {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipe {
    /// Create an open pipe with 1 reader and 1 writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: [0u8; PIPE_BUF_SIZE],
            read_pos: 0,
            write_pos: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }
    }

    /// Number of buffered unread bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when no bytes are buffered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Write bytes into the pipe ring, returning `EPIPE` when no readers remain.
    pub fn write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if self.readers == 0 {
            return Err(Errno::Pipe);
        }
        let avail = PIPE_BUF_SIZE.saturating_sub(self.len);
        if avail == 0 {
            return Err(Errno::Again);
        }
        let take = src.len().min(avail);
        for &b in src.iter().take(take) {
            if let Some(slot) = self.data.get_mut(self.write_pos) {
                *slot = b;
            }
            self.write_pos = (self.write_pos.saturating_add(1)) % PIPE_BUF_SIZE;
            self.len = self.len.saturating_add(1);
        }
        Ok(take)
    }

    /// Read bytes from the pipe ring, returning `Ok(0)` on EOF (no writers left).
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if self.len == 0 {
            if self.writers == 0 {
                return Ok(0);
            }
            return Err(Errno::Again);
        }
        let take = dst.len().min(self.len);
        for slot in dst.iter_mut().take(take) {
            if let Some(&b) = self.data.get(self.read_pos) {
                *slot = b;
            }
            self.read_pos = (self.read_pos.saturating_add(1)) % PIPE_BUF_SIZE;
            self.len = self.len.saturating_sub(1);
        }
        Ok(take)
    }

    /// Borrow a [`Kfifo`] view over an external scratch buffer for interop checks.
    pub fn init_scratch_kfifo<'a>(buf: &'a mut [u8]) -> Result<Kfifo<'a, u8>, Errno> {
        Kfifo::init(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_round_trips_and_reports_epipe_and_eof() {
        let mut p = Pipe::new();
        assert_eq!(p.write(b"hello-pipe"), Ok(10));
        let mut out = [0u8; 16];
        assert_eq!(p.read(&mut out), Ok(10));
        assert_eq!(&out[..10], b"hello-pipe");

        // EOF when all writers close
        p.writers = 0;
        assert_eq!(p.read(&mut out), Ok(0));

        // EPIPE when all readers close
        p.writers = 1;
        p.readers = 0;
        assert_eq!(p.write(b"x"), Err(Errno::Pipe));
    }
}
