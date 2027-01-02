//! Deterministic, zero-allocation 16550A UART register & FIFO model for Ferrux.
//!
//! Provides a `#![no_std]`, `#![forbid(unsafe_code)]`, fixed-capacity model of:
//! - Line configuration (`baud_divisor`, data bits `5..=8`, parity `None`/`Even`/`Odd`,
//!   stop bits `1`/`2`) via `LCR`/`DLAB`
//! - `IER`, `IIR`/`FCR`, `LCR`, `MCR` (including loopback mode), `LSR` (`DR`, `OE`, `THRE`,
//!   `TEMT`), `MSR`, and `SCR` register semantics
//! - Fixed-capacity TX/RX FIFOs with latched overrun error (`OE`) when RX is full
//! - Checked [`Uart16550::write_reg`] and [`Uart16550::read_reg`] dispatch returning
//!   `Err(Errno::Einval)` for invalid register offsets
//! - Deterministic [`Uart16550::hash_state`] helper for simulation testing (DST)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub use ferrux_traits::{CharDevice, ConsoleDevice};

use ferrux_types::{DeterministicHasher, DevId, Errno, PollFlags};

/// Standard Linux serial TTY major number (`TTY_MAJOR`).
pub const UART_TTY_MAJOR: u32 = 4;
/// Standard Linux `ttyS0` minor number.
pub const UART_TTYS0_MINOR: u32 = 64;

/// Receive Buffer / Transmit Holding / Divisor Latch Low (`offset 0`).
pub const REG_RBR_THR_DLL: u8 = 0;
/// Interrupt Enable / Divisor Latch High (`offset 1`).
pub const REG_IER_DLM: u8 = 1;
/// Interrupt Identification (read) / FIFO Control (write) (`offset 2`).
pub const REG_IIR_FCR: u8 = 2;
/// Line Control Register (`offset 3`).
pub const REG_LCR: u8 = 3;
/// Modem Control Register (`offset 4`).
pub const REG_MCR: u8 = 4;
/// Line Status Register (`offset 5`).
pub const REG_LSR: u8 = 5;
/// Modem Status Register (`offset 6`).
pub const REG_MSR: u8 = 6;
/// Scratch Register (`offset 7`).
pub const REG_SCR: u8 = 7;

/// `LCR` word length select mask (`5..=8` data bits).
pub const LCR_WLS_MASK: u8 = 0x03;
/// `LCR` stop bits select (`0` = 1 stop bit, `1` = 2 stop bits).
pub const LCR_STB: u8 = 0x04;
/// `LCR` parity enable.
pub const LCR_PEN: u8 = 0x08;
/// `LCR` even parity select (used when `LCR_PEN` is set).
pub const LCR_EPS: u8 = 0x10;
/// `LCR` Divisor Latch Access Bit.
pub const LCR_DLAB: u8 = 0x80;

/// `IER` received data available interrupt enable.
pub const IER_RDI: u8 = 0x01;
/// `IER` transmitter holding register empty interrupt enable.
pub const IER_THRI: u8 = 0x02;
/// `IER` receiver line status interrupt enable.
pub const IER_RLSI: u8 = 0x04;
/// `IER` modem status interrupt enable.
pub const IER_MSI: u8 = 0x08;

/// `FCR` FIFO enable.
pub const FCR_FIFO_EN: u8 = 0x01;
/// `FCR` clear RX FIFO.
pub const FCR_CLEAR_RX: u8 = 0x02;
/// `FCR` clear TX FIFO.
pub const FCR_CLEAR_TX: u8 = 0x04;
/// `IIR` bits 7:6 set when 16550A FIFOs are enabled (`FCR_FIFO_EN`).
pub const IIR_FIFO_ENABLED: u8 = 0xC0;

/// `MCR` Data Terminal Ready.
pub const MCR_DTR: u8 = 0x01;
/// `MCR` Request To Send.
pub const MCR_RTS: u8 = 0x02;
/// `MCR` internal loopback mode.
pub const MCR_LOOP: u8 = 0x10;

/// `LSR` Data Ready (RX FIFO non-empty).
pub const LSR_DR: u8 = 0x01;
/// `LSR` Overrun Error (latched when RX FIFO is full; cleared on `LSR` read).
pub const LSR_OE: u8 = 0x02;
/// `LSR` Transmitter Holding Register Empty.
pub const LSR_THRE: u8 = 0x20;
/// `LSR` Transmitter Empty.
pub const LSR_TEMT: u8 = 0x40;

/// Default 16550A FIFO depth.
pub const DEFAULT_FIFO_CAP: usize = 16;

/// Serial parity mode decoded from `LCR`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum Parity {
    None,
    Even,
    Odd,
}

/// Serial stop bit count decoded from `LCR`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum StopBits {
    One,
    Two,
}

/// Decoded UART line framing and baud divisor configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LineConfig {
    pub baud_divisor: u16,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: StopBits,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct RingFifo<const CAP: usize> {
    buf: [u8; CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const CAP: usize> RingFifo<CAP> {
    const fn new() -> Self {
        Self {
            buf: [0u8; CAP],
            head: 0,
            tail: 0,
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
        self.len >= CAP
    }

    fn clear(&mut self) {
        self.buf.fill(0);
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    fn push(&mut self, byte: u8) -> bool {
        if CAP == 0 || self.is_full() {
            return false;
        }
        if let Some(slot) = self.buf.get_mut(self.tail) {
            *slot = byte;
        }
        self.tail = self.tail.saturating_add(1).checked_rem(CAP).unwrap_or(0);
        self.len = self.len.saturating_add(1);
        true
    }

    fn pop(&mut self) -> Option<u8> {
        if self.is_empty() || CAP == 0 {
            return None;
        }
        let byte = self.buf.get(self.head).copied()?;
        self.head = self.head.saturating_add(1).checked_rem(CAP).unwrap_or(0);
        self.len = self.len.saturating_sub(1);
        Some(byte)
    }

    fn hash_into(&self, h: &mut DeterministicHasher) {
        h.write_u64(self.head as u64);
        h.write_u64(self.tail as u64);
        h.write_u64(self.len as u64);
        h.write_bytes(&self.buf);
    }
}

/// Deterministic, fixed-capacity 16550A UART controller.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Uart16550<const FIFO_CAP: usize = DEFAULT_FIFO_CAP> {
    baud_divisor: u16,
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    msr: u8,
    scr: u8,
    overrun: bool,
    rx_fifo: RingFifo<FIFO_CAP>,
    tx_fifo: RingFifo<FIFO_CAP>,
}

impl<const FIFO_CAP: usize> Default for Uart16550<FIFO_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const FIFO_CAP: usize> Uart16550<FIFO_CAP> {
    /// Creates a reset 16550A UART (8N1, divisor 1, empty TX/RX FIFOs).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            baud_divisor: 1,
            ier: 0,
            fcr: 0,
            lcr: LCR_WLS_MASK, // 8N1 default
            mcr: 0,
            msr: 0,
            scr: 0,
            overrun: false,
            rx_fifo: RingFifo::new(),
            tx_fifo: RingFifo::new(),
        }
    }

    /// Returns whether `LCR_DLAB` is currently enabled.
    #[must_use]
    pub const fn dlab(&self) -> bool {
        (self.lcr & LCR_DLAB) != 0
    }

    /// Returns whether internal loopback mode (`MCR_LOOP`) is enabled.
    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        (self.mcr & MCR_LOOP) != 0
    }

    /// Returns the currently latched baud divisor (`(DLM << 8) | DLL`).
    #[must_use]
    pub const fn baud_divisor(&self) -> u16 {
        self.baud_divisor
    }

    /// Decodes the current [`LineConfig`] from `baud_divisor` and `LCR`.
    #[must_use]
    pub const fn line_config(&self) -> LineConfig {
        let data_bits = match self.lcr & LCR_WLS_MASK {
            0 => 5,
            1 => 6,
            2 => 7,
            _ => 8,
        };
        let parity = if (self.lcr & LCR_PEN) == 0 {
            Parity::None
        } else if (self.lcr & LCR_EPS) != 0 {
            Parity::Even
        } else {
            Parity::Odd
        };
        let stop_bits = if (self.lcr & LCR_STB) != 0 {
            StopBits::Two
        } else {
            StopBits::One
        };
        LineConfig {
            baud_divisor: self.baud_divisor,
            data_bits,
            parity,
            stop_bits,
        }
    }

    /// Returns the number of bytes buffered in the RX FIFO.
    #[must_use]
    pub const fn rx_len(&self) -> usize {
        self.rx_fifo.len()
    }

    /// Returns the number of bytes buffered in the TX FIFO.
    #[must_use]
    pub const fn tx_len(&self) -> usize {
        self.tx_fifo.len()
    }

    /// Returns whether the overrun error (`OE`) latch is currently set.
    #[must_use]
    pub const fn is_overrun(&self) -> bool {
        self.overrun
    }

    /// Injects an incoming byte from the external wire into the RX FIFO.
    ///
    /// Returns `false` and latches `LSR_OE` if the RX FIFO is full.
    pub fn push_rx(&mut self, byte: u8) -> bool {
        if self.rx_fifo.push(byte) {
            true
        } else {
            self.overrun = true;
            false
        }
    }

    /// Pops the next outgoing byte from the TX FIFO.
    pub fn pop_tx(&mut self) -> Option<u8> {
        self.tx_fifo.pop()
    }

    /// Writes a byte to a 16550A register offset (`0..=7`).
    ///
    /// Returns `Err(Errno::Einval)` for invalid offsets (`>= 8`).
    pub fn write_reg(&mut self, offset: u8, value: u8) -> Result<(), Errno> {
        match offset {
            REG_RBR_THR_DLL => {
                if self.dlab() {
                    let [_, hi] = self.baud_divisor.to_le_bytes();
                    self.baud_divisor = u16::from_le_bytes([value, hi]);
                } else if self.is_loopback() {
                    let _ = self.push_rx(value);
                } else {
                    let _ = self.tx_fifo.push(value);
                }
            }
            REG_IER_DLM => {
                if self.dlab() {
                    let [lo, _] = self.baud_divisor.to_le_bytes();
                    self.baud_divisor = u16::from_le_bytes([lo, value]);
                } else {
                    self.ier = value & 0x0F;
                }
            }
            REG_IIR_FCR => {
                self.fcr = value & FCR_FIFO_EN;
                if (value & FCR_CLEAR_RX) != 0 {
                    self.rx_fifo.clear();
                    self.overrun = false;
                }
                if (value & FCR_CLEAR_TX) != 0 {
                    self.tx_fifo.clear();
                }
            }
            REG_LCR => self.lcr = value,
            REG_MCR => self.mcr = value,
            REG_LSR | REG_MSR => {} // Read-only status registers
            REG_SCR => self.scr = value,
            _ => return Err(Errno::Einval),
        }
        Ok(())
    }

    /// Reads a byte from a 16550A register offset (`0..=7`).
    ///
    /// Reading `REG_LSR` clears the latched `LSR_OE` overrun bit.
    /// Returns `Err(Errno::Einval)` for invalid offsets (`>= 8`).
    pub fn read_reg(&mut self, offset: u8) -> Result<u8, Errno> {
        let val = match offset {
            REG_RBR_THR_DLL => {
                if self.dlab() {
                    let [lo, _] = self.baud_divisor.to_le_bytes();
                    lo
                } else {
                    self.rx_fifo.pop().unwrap_or(0)
                }
            }
            REG_IER_DLM => {
                if self.dlab() {
                    let [_, hi] = self.baud_divisor.to_le_bytes();
                    hi
                } else {
                    self.ier
                }
            }
            REG_IIR_FCR => {
                let mut iir = if (self.ier & IER_RLSI) != 0 && self.overrun {
                    0x06
                } else if (self.ier & IER_RDI) != 0 && !self.rx_fifo.is_empty() {
                    0x04
                } else if (self.ier & IER_THRI) != 0 && self.tx_fifo.is_empty() {
                    0x02
                } else {
                    0x01
                };
                if (self.fcr & FCR_FIFO_EN) != 0 {
                    iir |= IIR_FIFO_ENABLED;
                }
                iir
            }
            REG_LCR => self.lcr,
            REG_MCR => self.mcr,
            REG_LSR => {
                let mut lsr = 0u8;
                if !self.rx_fifo.is_empty() {
                    lsr |= LSR_DR;
                }
                if self.overrun {
                    lsr |= LSR_OE;
                    self.overrun = false;
                }
                if self.tx_fifo.is_empty() {
                    lsr |= LSR_THRE | LSR_TEMT;
                }
                lsr
            }
            REG_MSR => self.msr,
            REG_SCR => self.scr,
            _ => return Err(Errno::Einval),
        };
        Ok(val)
    }

    /// Computes a deterministic FNV-1a 64-bit hash of all registers and TX/RX FIFOs.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(u32::from(self.baud_divisor));
        h.write_bytes(&[
            self.ier,
            self.fcr,
            self.lcr,
            self.mcr,
            self.msr,
            self.scr,
            u8::from(self.overrun),
        ]);
        self.rx_fifo.hash_into(&mut h);
        self.tx_fifo.hash_into(&mut h);
        h.finish()
    }
}

impl<const FIFO_CAP: usize> CharDevice for Uart16550<FIFO_CAP> {
    fn dev_id(&self) -> DevId {
        DevId::makedev(UART_TTY_MAJOR, UART_TTYS0_MINOR)
    }

    fn read(&mut self, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.is_empty() {
            return Ok(0);
        }
        self.overrun = false;
        let mut read = 0usize;
        for slot in dst.iter_mut() {
            match self.rx_fifo.pop() {
                Some(byte) => {
                    *slot = byte;
                    read = read.saturating_add(1);
                }
                None => break,
            }
        }
        if read == 0 {
            Err(Errno::Eagain)
        } else {
            Ok(read)
        }
    }

    fn write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        if src.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        for &byte in src {
            let pushed = if self.is_loopback() {
                self.rx_fifo.push(byte)
            } else {
                self.tx_fifo.push(byte)
            };
            if pushed {
                written = written.saturating_add(1);
            } else {
                break;
            }
        }
        if written == 0 {
            Err(Errno::Eagain)
        } else {
            Ok(written)
        }
    }

    fn poll_readiness(&self) -> PollFlags {
        let mut flags = PollFlags::empty();
        if !self.rx_fifo.is_empty() {
            flags |= PollFlags::POLLIN;
        }
        let tx_ready = if self.is_loopback() {
            !self.rx_fifo.is_full()
        } else {
            !self.tx_fifo.is_full()
        };
        if tx_ready {
            flags |= PollFlags::POLLOUT;
        }
        if self.overrun {
            flags |= PollFlags::POLLERR;
        }
        flags
    }
}

impl<const FIFO_CAP: usize> ConsoleDevice for Uart16550<FIFO_CAP> {
    fn write_console(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        CharDevice::write(self, bytes)
    }

    fn flush_console(&mut self) -> Result<(), Errno> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uart_console_device_read_write_and_backpressure() -> Result<(), Errno> {
        let mut uart: Uart16550<2> = Uart16550::new();
        assert_eq!(
            uart.dev_id(),
            DevId::makedev(UART_TTY_MAJOR, UART_TTYS0_MINOR)
        );
        assert_eq!(uart.poll_readiness(), PollFlags::POLLOUT);
        let mut one = [0u8; 1];
        assert_eq!(uart.read(&mut one), Err(Errno::Eagain));

        assert_eq!(uart.write_console(b"A")?, 1);
        assert_eq!(uart.write_console(b"B")?, 1);
        uart.flush_console()?;
        assert_eq!(uart.poll_readiness(), PollFlags::empty());
        assert_eq!(uart.write_console(b"C"), Err(Errno::Eagain));
        assert_eq!(uart.pop_tx(), Some(b'A'));
        assert_eq!(uart.pop_tx(), Some(b'B'));
        assert!(uart.poll_readiness().contains(PollFlags::POLLOUT));
        Ok(())
    }

    #[test]
    fn uart_poll_ready_reports_pollin_and_pollerr() -> Result<(), Errno> {
        let mut uart: Uart16550<1> = Uart16550::new();
        assert!(uart.push_rx(0x42));
        assert!(!uart.push_rx(0x43));
        assert_eq!(
            uart.poll_readiness(),
            PollFlags::POLLIN | PollFlags::POLLOUT | PollFlags::POLLERR
        );
        let mut one = [0u8; 1];
        assert_eq!(uart.read(&mut one)?, 1);
        assert_eq!(one, [0x42]);
        assert_eq!(uart.read(&mut one), Err(Errno::Eagain));
        Ok(())
    }
}
