// SPDX-License-Identifier: GPL-2.0-or-later
//! Kernel FIFO matching Linux `lib/kfifo.c`.
//!
//! The buffer is caller-owned. Capacity is rounded down to a power of two so
//! the wrapping indices stay valid. Allocation, user copies, and DMA helpers
//! stay out because this port has no allocator and forbids `unsafe`.

use crate::errno::Errno;

/// Linux `struct __kfifo` over a caller-owned element buffer.
#[derive(Debug)]
pub struct Kfifo<'a, T> {
    in_: u32,
    out: u32,
    mask: u32,
    buf: &'a mut [T],
}

fn rounddown_pow_of_two(mut n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
    #[cfg(target_pointer_width = "64")]
    {
        n |= n >> 32;
    }
    (n >> 1) + 1
}

impl<'a, T: Copy> Kfifo<'a, T> {
    /// Linux `kfifo_init` / `INIT_KFIFO`. Capacity is rounded down to a power of two.
    pub fn init(buf: &'a mut [T]) -> Result<Self, Errno> {
        let size = rounddown_pow_of_two(buf.len());
        if size < 2 {
            return Err(Errno::Inval);
        }
        Ok(Self {
            in_: 0,
            out: 0,
            mask: (size - 1) as u32,
            buf,
        })
    }

    /// Linux `kfifo_initialized`.
    #[must_use]
    pub fn initialized(&self) -> bool {
        self.mask != 0
    }

    /// Linux `kfifo_size`.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.mask + 1
    }

    /// Linux `kfifo_len`.
    #[must_use]
    pub fn len(&self) -> u32 {
        self.in_.wrapping_sub(self.out)
    }

    /// Whether the FIFO holds no elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.in_ == self.out
    }

    /// Linux `kfifo_is_full`.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.len() > self.mask
    }

    /// Linux `kfifo_avail`.
    #[must_use]
    pub fn avail(&self) -> u32 {
        self.size() - self.len()
    }

    /// Linux `kfifo_reset`.
    pub fn reset(&mut self) {
        self.in_ = 0;
        self.out = 0;
    }

    /// Linux `kfifo_reset_out`.
    pub fn reset_out(&mut self) {
        self.out = self.in_;
    }

    fn unused(&self) -> u32 {
        self.size() - self.len()
    }

    fn copy_in(&mut self, src: &[T], off: u32) {
        let size = self.size();
        let off = off & self.mask;
        let first = (size - off).min(src.len() as u32) as usize;
        let start = off as usize;
        self.buf[start..start + first].copy_from_slice(&src[..first]);
        if first < src.len() {
            self.buf[..src.len() - first].copy_from_slice(&src[first..]);
        }
    }

    fn copy_out(&self, dst: &mut [T], off: u32) {
        let size = self.size();
        let off = off & self.mask;
        let first = (size - off).min(dst.len() as u32) as usize;
        let start = off as usize;
        dst[..first].copy_from_slice(&self.buf[start..start + first]);
        if first < dst.len() {
            let rest = dst.len() - first;
            dst[first..].copy_from_slice(&self.buf[..rest]);
        }
    }

    /// Linux `kfifo_put`. Returns 1 on success, 0 when full.
    pub fn put(&mut self, val: T) -> u32 {
        if self.is_full() {
            return 0;
        }
        let idx = (self.in_ & self.mask) as usize;
        self.buf[idx] = val;
        self.in_ = self.in_.wrapping_add(1);
        1
    }

    /// Linux `kfifo_get`. Returns 1 on success, 0 when empty.
    pub fn get(&mut self, val: &mut T) -> u32 {
        if self.is_empty() {
            return 0;
        }
        let idx = (self.out & self.mask) as usize;
        *val = self.buf[idx];
        self.out = self.out.wrapping_add(1);
        1
    }

    /// Linux `kfifo_peek`. Returns 1 on success, 0 when empty.
    #[must_use]
    pub fn peek(&self, val: &mut T) -> u32 {
        if self.is_empty() {
            return 0;
        }
        let idx = (self.out & self.mask) as usize;
        *val = self.buf[idx];
        1
    }

    /// Linux `kfifo_in`. Returns the number of elements copied.
    pub fn in_slice(&mut self, buf: &[T]) -> u32 {
        let len = (buf.len() as u32).min(self.unused());
        self.copy_in(&buf[..len as usize], self.in_);
        self.in_ = self.in_.wrapping_add(len);
        len
    }

    /// Linux `kfifo_out_peek`.
    #[must_use]
    pub fn out_peek(&self, buf: &mut [T]) -> u32 {
        let len = (buf.len() as u32).min(self.len());
        self.copy_out(&mut buf[..len as usize], self.out);
        len
    }

    /// Linux `kfifo_out`.
    pub fn out_slice(&mut self, buf: &mut [T]) -> u32 {
        let len = self.out_peek(buf);
        self.out = self.out.wrapping_add(len);
        len
    }

    /// Linux `kfifo_skip`.
    pub fn skip(&mut self) {
        if !self.is_empty() {
            self.out = self.out.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KFIFO_SIZE: usize = 32;
    const N_ELEMENTS: usize = 5;

    #[test]
    fn reset_clears_the_fifo() {
        let mut buf = [0u8; KFIFO_SIZE];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        assert_eq!(fifo.put(1), 1);
        assert_eq!(fifo.put(2), 1);
        assert_eq!(fifo.put(3), 1);
        assert_eq!(fifo.len(), 3);
        fifo.reset();
        assert_eq!(fifo.len(), 0);
        assert!(fifo.is_empty());
    }

    #[test]
    fn init_defines_an_empty_fifo() {
        let mut buf = [0u8; KFIFO_SIZE];
        let fifo = Kfifo::init(&mut buf).unwrap();
        assert!(fifo.initialized());
        assert!(fifo.is_empty());
        assert_eq!(fifo.len(), 0);
        assert_eq!(fifo.size(), KFIFO_SIZE as u32);
    }

    #[test]
    fn len_counts_stored_elements() {
        let mut buffer1 = [0u8; N_ELEMENTS];
        for (i, slot) in buffer1.iter_mut().enumerate() {
            *slot = (i + 1) as u8;
        }
        let mut buf = [0u8; KFIFO_SIZE];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        assert_eq!(fifo.len(), 0);
        assert_eq!(fifo.in_slice(&buffer1), N_ELEMENTS as u32);
        assert_eq!(fifo.len(), N_ELEMENTS as u32);
        assert_eq!(fifo.in_slice(&buffer1), N_ELEMENTS as u32);
        assert_eq!(fifo.len(), (N_ELEMENTS * 2) as u32);
        fifo.reset();
        assert_eq!(fifo.len(), 0);
    }

    #[test]
    fn put_inserts_and_get_pops() {
        let mut out_data = 0u8;
        let elements = [3u8, 5, 11];
        let mut buf = [0u8; KFIFO_SIZE];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        assert_eq!(fifo.get(&mut out_data), 0);
        assert_eq!(out_data, 0);
        for value in elements {
            assert_eq!(fifo.put(value), 1);
        }
        for value in elements {
            assert_eq!(fifo.get(&mut out_data), 1);
            assert_eq!(out_data, value);
        }
    }

    #[test]
    fn in_inserts_multiple_elements() {
        let in_buffer = [11u8, 25, 65];
        let mut out_data = 0u8;
        let mut buf = [0u8; KFIFO_SIZE];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        assert_eq!(fifo.in_slice(&in_buffer), 3);
        for value in in_buffer {
            assert_eq!(fifo.get(&mut out_data), 1);
            assert_eq!(out_data, value);
        }
    }

    #[test]
    fn out_pops_multiple_elements() {
        let in_buffer = [11u8, 25, 65];
        let mut out_buffer = [0u8; 3];
        let mut buf = [0u8; KFIFO_SIZE];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        for value in in_buffer {
            assert_eq!(fifo.put(value), 1);
        }
        assert_eq!(fifo.out_slice(&mut out_buffer), 3);
        assert_eq!(out_buffer, in_buffer);
        assert!(fifo.is_empty());
    }

    #[test]
    fn peek_does_not_remove_elements() {
        let mut out_data = 0u8;
        let mut buf = [0u8; KFIFO_SIZE];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        assert_eq!(fifo.peek(&mut out_data), 0);
        assert_eq!(fifo.put(3), 1);
        assert_eq!(fifo.put(5), 1);
        assert_eq!(fifo.put(11), 1);
        assert_eq!(fifo.len(), 3);
        assert_eq!(fifo.peek(&mut out_data), 1);
        assert_eq!(out_data, 3);
        assert_eq!(fifo.len(), 3);
        assert_eq!(fifo.peek(&mut out_data), 1);
        assert_eq!(out_data, 3);
        assert_eq!(fifo.len(), 3);
    }

    #[test]
    fn wraparound_and_full_fifo() {
        let mut buf = [0u8; 4];
        let mut fifo = Kfifo::init(&mut buf).unwrap();
        assert_eq!(fifo.in_slice(&[1, 2, 3, 4]), 4);
        assert!(fifo.is_full());
        assert_eq!(fifo.put(5), 0);
        let mut out = [0u8; 2];
        assert_eq!(fifo.out_slice(&mut out), 2);
        assert_eq!(out, [1, 2]);
        assert_eq!(fifo.in_slice(&[5, 6]), 2);
        let mut rest = [0u8; 4];
        assert_eq!(fifo.out_slice(&mut rest), 4);
        assert_eq!(rest, [3, 4, 5, 6]);
    }

    #[test]
    fn short_buffer_is_einval() {
        let mut buf = [0u8; 1];
        assert!(matches!(Kfifo::init(&mut buf), Err(Errno::Inval)));
        let mut odd = [0u8; 6];
        let fifo = Kfifo::init(&mut odd).unwrap();
        assert_eq!(fifo.size(), 4);
    }
}
