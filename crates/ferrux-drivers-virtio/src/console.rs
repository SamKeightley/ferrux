// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic `virtio-console` state machine with bounded byte rings.

use ferrux_types::{DeterministicHasher, Errno};

use crate::device::{
    FeatureSet, VIRTIO_F_VERSION_1, VirtioDevice, VirtioDeviceKind, VirtioLifecycle,
};
use crate::queue::Virtqueue;

/// VirtIO console feature bit: configuration `cols` and `rows` are valid.
pub const VIRTIO_CONSOLE_F_SIZE: u64 = 1u64 << 0;
/// VirtIO console feature bit: multiple ports supported.
pub const VIRTIO_CONSOLE_F_MULTIPORT: u64 = 1u64 << 1;

#[derive(Debug, Clone)]
struct ByteRing<const BUF: usize> {
    buf: [u8; BUF],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const BUF: usize> ByteRing<BUF> {
    const fn new() -> Self {
        Self {
            buf: [0u8; BUF],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push_slice(&mut self, src: &[u8]) -> Result<usize, Errno> {
        let mut written = 0usize;
        for &byte in src {
            if self.len >= BUF {
                break;
            }
            let slot = self.buf.get_mut(self.tail).ok_or(Errno::Erange)?;
            *slot = byte;
            let next = self.tail.saturating_add(1);
            self.tail = if next >= BUF { 0 } else { next };
            self.len = self.len.saturating_add(1);
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    fn pop_slice(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        let mut read = 0usize;
        for out in dst.iter_mut() {
            if self.len == 0 {
                break;
            }
            let byte = self.buf.get(self.head).copied().ok_or(Errno::Erange)?;
            *out = byte;
            let next = self.head.saturating_add(1);
            self.head = if next >= BUF { 0 } else { next };
            self.len = self.len.saturating_sub(1);
            read = read.saturating_add(1);
        }
        Ok(read)
    }

    fn reset(&mut self) {
        self.buf = [0u8; BUF];
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > BUF || self.head >= BUF || self.tail >= BUF {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    fn write_digest(&self, h: &mut DeterministicHasher) {
        h.write_u64(u64::try_from(self.head).unwrap_or(0));
        h.write_u64(u64::try_from(self.tail).unwrap_or(0));
        h.write_u64(u64::try_from(self.len).unwrap_or(0));
        h.write_bytes(&self.buf);
    }
}

/// Deterministic `virtio-console` state machine with bounded byte rings.
#[derive(Debug, Clone)]
pub struct VirtioConsole<const Q: usize, const BUF: usize> {
    lifecycle: VirtioLifecycle,
    rx_queue: Virtqueue<Q>,
    tx_queue: Virtqueue<Q>,
    cols: u16,
    rows: u16,
    rx_buf: ByteRing<BUF>,
    tx_buf: ByteRing<BUF>,
}

impl<const Q: usize, const BUF: usize> VirtioConsole<Q, BUF> {
    pub fn new(cols: u16, rows: u16) -> Result<Self, Errno> {
        if BUF == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            lifecycle: VirtioLifecycle::new(),
            rx_queue: Virtqueue::new()?,
            tx_queue: Virtqueue::new()?,
            cols,
            rows,
            rx_buf: ByteRing::new(),
            tx_buf: ByteRing::new(),
        })
    }

    #[must_use]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    #[must_use]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    #[must_use]
    pub const fn rx_pending(&self) -> usize {
        self.rx_buf.len
    }

    #[must_use]
    pub const fn tx_pending(&self) -> usize {
        self.tx_buf.len
    }

    #[must_use]
    pub const fn offered_features(&self) -> FeatureSet {
        FeatureSet(VIRTIO_F_VERSION_1 | VIRTIO_CONSOLE_F_SIZE)
    }

    pub fn init(&mut self, driver_want: FeatureSet) -> Result<FeatureSet, Errno> {
        let offered = self.offered_features();
        self.lifecycle.init_full(offered, driver_want)
    }

    /// Driver-side: writes bytes into the console TX ring.
    pub fn write_tx(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let written = self.tx_buf.push_slice(src)?;
        if written == 0 {
            return Err(Errno::Eagain);
        }
        Ok(written)
    }

    /// Host/simulation-side: drains bytes written by the guest driver.
    pub fn drain_tx(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        self.tx_buf.pop_slice(dst)
    }

    /// Host/simulation-side: injects input bytes into the console RX ring.
    pub fn inject_rx(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.rx_buf.push_slice(src)
    }

    /// Driver-side: reads available input bytes from the console RX ring.
    pub fn read_rx(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if !self.lifecycle.is_ready() {
            return Err(Errno::Eagain);
        }
        self.rx_buf.pop_slice(dst)
    }

    pub fn reset(&mut self) {
        self.lifecycle.reset();
        self.rx_queue.reset();
        self.tx_queue.reset();
        self.rx_buf.reset();
        self.tx_buf.reset();
    }
}

impl<const Q: usize, const BUF: usize> VirtioDevice for VirtioConsole<Q, BUF> {
    fn kind(&self) -> VirtioDeviceKind {
        VirtioDeviceKind::Console
    }

    fn lifecycle(&self) -> &VirtioLifecycle {
        &self.lifecycle
    }

    fn state_digest(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(VirtioDeviceKind::Console.device_id());
        self.lifecycle.write_digest(&mut h);
        self.rx_queue.write_digest(&mut h);
        self.tx_queue.write_digest(&mut h);
        h.write_u32(u32::from(self.cols));
        h.write_u32(u32::from(self.rows));
        self.rx_buf.write_digest(&mut h);
        self.tx_buf.write_digest(&mut h);
        h.finish()
    }

    fn verify_invariants(&self) -> Result<(), Errno> {
        self.lifecycle.verify_invariants()?;
        self.rx_queue.verify_invariants()?;
        self.tx_queue.verify_invariants()?;
        self.rx_buf.verify_invariants()?;
        self.tx_buf.verify_invariants()?;
        Ok(())
    }
}
