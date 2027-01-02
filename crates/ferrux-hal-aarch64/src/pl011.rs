//! ARM PrimeCell PL011 UART register offsets, bit masks, layout descriptor, and deterministic mock FIFO.

use ferrux_hal_tcb::{IoMemRegion, PhysAddr};
use ferrux_types::{DeterministicHasher, Errno};

pub const DR: u64 = 0x00;
pub const RSR_ECR: u64 = 0x04;
pub const FR: u64 = 0x18;
pub const IBRD: u64 = 0x24;
pub const FBRD: u64 = 0x28;
pub const LCR_H: u64 = 0x2C;
pub const CR: u64 = 0x30;
pub const IFLS: u64 = 0x34;
pub const IMSC: u64 = 0x38;
pub const RIS: u64 = 0x3C;
pub const MIS: u64 = 0x40;
pub const ICR: u64 = 0x44;
pub const DMACR: u64 = 0x48;
/// Standard PL011 MMIO aperture size (4 KiB).
pub const MIN_SIZE: u64 = 0x1000;

pub const FR_BUSY: u32 = 1 << 3;
pub const FR_RXFE: u32 = 1 << 4;
pub const FR_TXFF: u32 = 1 << 5;
pub const FR_RXFF: u32 = 1 << 6;
pub const FR_TXFE: u32 = 1 << 7;

pub const LCR_H_FEN: u32 = 1 << 4;
pub const LCR_H_WLEN_8: u32 = 0b11 << 5;

pub const CR_UARTEN: u32 = 1 << 0;
pub const CR_TXE: u32 = 1 << 8;
pub const CR_RXE: u32 = 1 << 9;

pub const IMSC_RXIM: u32 = 1 << 4;
pub const IMSC_TXIM: u32 = 1 << 5;

/// Validated PL011 UART MMIO layout descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Pl011Layout {
    region: IoMemRegion,
}

impl Pl011Layout {
    /// Validates a page-aligned PL011 MMIO aperture (at least 4 KiB).
    pub const fn new(base: PhysAddr, len: u64) -> Result<Self, Errno> {
        if len < MIN_SIZE {
            return Err(Errno::Einval);
        }
        match IoMemRegion::new(base, len) {
            Ok(region) => {
                if !region.is_page_aligned() {
                    return Err(Errno::Einval);
                }
                Ok(Self { region })
            }
            Err(e) => Err(e),
        }
    }

    /// Underlying validated [`IoMemRegion`].
    #[must_use]
    pub const fn region(self) -> IoMemRegion {
        self.region
    }

    /// Returns the validated physical address for a 32-bit PL011 register at `offset`.
    pub const fn reg32_addr(self, offset: u64) -> Result<PhysAddr, Errno> {
        if (offset & 0x3) != 0 {
            return Err(Errno::Einval);
        }
        self.region.checked_offset(offset, 4)
    }
}

/// Fixed-capacity deterministic ring buffer for [`Pl011Mock`] (zero allocation, zero panics).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
struct ByteFifo<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> ByteFifo<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            head: 0,
            len: 0,
        }
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn is_full(&self) -> bool {
        self.len >= N
    }

    fn push(&mut self, byte: u8) -> Result<(), Errno> {
        if N == 0 || self.is_full() {
            return Err(Errno::Eagain);
        }
        let tail = self.head.checked_add(self.len).ok_or(Errno::Eoverflow)?;
        let idx = tail.checked_rem(N).ok_or(Errno::Einval)?;
        let slot = self.buf.get_mut(idx).ok_or(Errno::Erange)?;
        *slot = byte;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    fn pop(&mut self) -> Option<u8> {
        if N == 0 || self.is_empty() {
            return None;
        }
        let byte = *self.buf.get(self.head)?;
        let next = self.head.checked_add(1)?;
        self.head = next.checked_rem(N)?;
        self.len = self.len.saturating_sub(1);
        Some(byte)
    }

    const fn verify_invariants(&self) -> Result<(), Errno> {
        if N == 0 || self.head >= N || self.len > N {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        let len_u64 = u64::try_from(self.len).unwrap_or(0);
        hasher.write_u64(len_u64);
        let mut i = 0usize;
        while i < self.len {
            if let Some(pos) = self.head.checked_add(i).and_then(|v| v.checked_rem(N))
                && let Some(&b) = self.buf.get(pos)
            {
                hasher.write_bytes(&[b]);
            }
            i = i.saturating_add(1);
        }
    }
}

/// Deterministic PL011 UART mock with 64-byte TX and RX FIFOs.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Pl011Mock {
    cr: u32,
    lcr_h: u32,
    imsc: u32,
    ris: u32,
    rx: ByteFifo<64>,
    tx: ByteFifo<64>,
}

impl Default for Pl011Mock {
    fn default() -> Self {
        Self::new()
    }
}

impl Pl011Mock {
    /// Creates an enabled 8N1 PL011 mock UART with empty FIFOs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cr: CR_UARTEN | CR_TXE | CR_RXE,
            lcr_h: LCR_H_WLEN_8 | LCR_H_FEN,
            imsc: 0,
            ris: IMSC_TXIM,
            rx: ByteFifo::new(),
            tx: ByteFifo::new(),
        }
    }

    /// Computes the live `FR` (Flag Register) bits from FIFO occupancy.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        let mut fr = 0u32;
        if self.rx.is_empty() {
            fr |= FR_RXFE;
        }
        if self.rx.is_full() {
            fr |= FR_RXFF;
        }
        if self.tx.is_empty() {
            fr |= FR_TXFE;
        }
        if self.tx.is_full() {
            fr |= FR_TXFF;
        }
        fr
    }

    /// Writes a byte into the TX FIFO (requires `UARTEN` and `TXE`).
    pub fn write_byte(&mut self, byte: u8) -> Result<(), Errno> {
        if (self.cr & (CR_UARTEN | CR_TXE)) != (CR_UARTEN | CR_TXE) {
            return Err(Errno::Enodev);
        }
        self.tx.push(byte)?;
        self.ris &= !IMSC_TXIM;
        Ok(())
    }

    /// Reads a byte from the RX FIFO (requires `UARTEN` and `RXE`).
    pub fn read_byte(&mut self) -> Result<u8, Errno> {
        if (self.cr & (CR_UARTEN | CR_RXE)) != (CR_UARTEN | CR_RXE) {
            return Err(Errno::Enodev);
        }
        let b = self.rx.pop().ok_or(Errno::Eagain)?;
        if self.rx.is_empty() {
            self.ris &= !IMSC_RXIM;
        }
        Ok(b)
    }

    /// Host-side helper to inject an incoming byte into the RX FIFO.
    pub fn push_rx_byte(&mut self, byte: u8) -> Result<(), Errno> {
        self.rx.push(byte)?;
        self.ris |= IMSC_RXIM;
        Ok(())
    }

    /// Host-side helper to drain the next transmitted byte from the TX FIFO.
    pub fn pop_tx_byte(&mut self) -> Option<u8> {
        let b = self.tx.pop();
        if self.tx.is_empty() {
            self.ris |= IMSC_TXIM;
        }
        b
    }

    /// Returns `MIS` (Masked Interrupt Status = `RIS & IMSC`).
    #[must_use]
    pub const fn mis(&self) -> u32 {
        self.ris & self.imsc
    }

    /// Updates `CR`.
    pub fn set_cr(&mut self, cr: u32) {
        self.cr = cr;
    }

    /// Updates `LCR_H`.
    pub fn set_lcr_h(&mut self, lcr_h: u32) {
        self.lcr_h = lcr_h;
    }

    /// Updates `IMSC`.
    pub fn set_imsc(&mut self, imsc: u32) {
        self.imsc = imsc;
    }

    /// Clears raw interrupt status bits indicated by `icr`.
    pub fn write_icr(&mut self, icr: u32) {
        self.ris &= !icr;
    }

    /// Verifies FIFO bounds invariants.
    pub const fn verify_invariants(&self) -> Result<(), Errno> {
        if let Err(e) = self.rx.verify_invariants() {
            return Err(e);
        }
        self.tx.verify_invariants()
    }

    /// Feeds PL011 state deterministically into `hasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.cr);
        hasher.write_u32(self.lcr_h);
        hasher.write_u32(self.imsc);
        hasher.write_u32(self.ris);
        self.rx.hash_state(hasher);
        self.tx.hash_state(hasher);
    }
}
