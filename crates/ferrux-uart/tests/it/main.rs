// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_traits::{CharDevice, ConsoleDevice};
use ferrux_types::{Errno, PollFlags};
use ferrux_uart::{
    FCR_CLEAR_RX, FCR_CLEAR_TX, FCR_FIFO_EN, IER_RDI, IER_RLSI, LCR_DLAB, LCR_EPS, LCR_PEN,
    LCR_STB, LCR_WLS_MASK, LSR_DR, LSR_OE, LSR_TEMT, LSR_THRE, MCR_LOOP, Parity, REG_IER_DLM,
    REG_IIR_FCR, REG_LCR, REG_LSR, REG_MCR, REG_RBR_THR_DLL, REG_SCR, StopBits, Uart16550,
};

#[test]
fn dlab_divisor_setup_and_line_config() {
    let mut uart: Uart16550<8> = Uart16550::new();

    // Enable DLAB and program divisor 0x0123 (DLL=0x23, DLM=0x01).
    assert_eq!(uart.write_reg(REG_LCR, LCR_DLAB | LCR_WLS_MASK), Ok(()));
    assert_eq!(uart.write_reg(REG_RBR_THR_DLL, 0x23), Ok(()));
    assert_eq!(uart.write_reg(REG_IER_DLM, 0x01), Ok(()));
    assert_eq!(uart.read_reg(REG_RBR_THR_DLL), Ok(0x23));
    assert_eq!(uart.read_reg(REG_IER_DLM), Ok(0x01));
    assert_eq!(uart.baud_divisor(), 0x0123);

    // Clear DLAB and configure 7E2.
    assert_eq!(
        uart.write_reg(REG_LCR, 0x02 | LCR_PEN | LCR_EPS | LCR_STB),
        Ok(())
    );
    let cfg = uart.line_config();
    assert_eq!(cfg.baud_divisor, 0x0123);
    assert_eq!(cfg.data_bits, 7);
    assert_eq!(cfg.parity, Parity::Even);
    assert_eq!(cfg.stop_bits, StopBits::Two);

    // Scratch register and invalid offsets.
    assert_eq!(uart.write_reg(REG_SCR, 0xA5), Ok(()));
    assert_eq!(uart.read_reg(REG_SCR), Ok(0xA5));
    assert_eq!(uart.read_reg(8), Err(Errno::Einval));
    assert_eq!(uart.write_reg(9, 0), Err(Errno::Einval));
}

#[test]
fn loopback_tx_to_rx_and_normal_tx_drain() {
    let mut uart: Uart16550<4> = Uart16550::new();
    assert_eq!(uart.write_reg(REG_IER_DLM, IER_RDI), Ok(()));
    assert_eq!(uart.write_reg(REG_MCR, MCR_LOOP), Ok(()));
    assert!(uart.is_loopback());

    // Write via THR loops straight into RX FIFO.
    assert_eq!(uart.write_reg(REG_RBR_THR_DLL, b'H'), Ok(()));
    assert_eq!(uart.write_reg(REG_RBR_THR_DLL, b'i'), Ok(()));
    assert_eq!(uart.rx_len(), 2);
    assert_eq!(uart.read_reg(REG_IIR_FCR), Ok(0x04)); // RDI pending
    assert_eq!(uart.read_reg(REG_LSR), Ok(LSR_DR | LSR_THRE | LSR_TEMT));

    assert_eq!(uart.read_reg(REG_RBR_THR_DLL), Ok(b'H'));
    assert_eq!(uart.read_reg(REG_RBR_THR_DLL), Ok(b'i'));
    assert_eq!(uart.read_reg(REG_LSR), Ok(LSR_THRE | LSR_TEMT));
    assert_eq!(uart.read_reg(REG_IIR_FCR), Ok(0x01)); // no interrupt

    // Disable loopback and verify external TX drain.
    assert_eq!(uart.write_reg(REG_MCR, 0), Ok(()));
    assert_eq!(uart.write_reg(REG_RBR_THR_DLL, b'!'), Ok(()));
    assert_eq!(uart.tx_len(), 1);
    assert_eq!(uart.pop_tx(), Some(b'!'));
    assert_eq!(uart.pop_tx(), None);
}

#[test]
fn rx_fifo_overrun_latching_and_fcr_clear() {
    let mut uart: Uart16550<2> = Uart16550::new();
    assert_eq!(uart.write_reg(REG_IER_DLM, IER_RLSI | IER_RDI), Ok(()));

    assert!(uart.push_rx(0x11));
    assert!(uart.push_rx(0x22));
    assert!(!uart.is_overrun());

    // Third byte overflows RX FIFO and latches LSR_OE.
    assert!(!uart.push_rx(0x33));
    assert!(uart.is_overrun());
    assert_eq!(uart.read_reg(REG_IIR_FCR), Ok(0x06)); // RLS interrupt priority

    // Reading LSR reports OE and clears the latch.
    assert_eq!(
        uart.read_reg(REG_LSR),
        Ok(LSR_DR | LSR_OE | LSR_THRE | LSR_TEMT)
    );
    assert!(!uart.is_overrun());
    assert_eq!(uart.read_reg(REG_LSR), Ok(LSR_DR | LSR_THRE | LSR_TEMT));

    // Clear FIFOs via FCR.
    assert_eq!(
        uart.write_reg(REG_IIR_FCR, FCR_FIFO_EN | FCR_CLEAR_RX | FCR_CLEAR_TX),
        Ok(())
    );
    assert_eq!(uart.rx_len(), 0);
    assert_eq!(uart.tx_len(), 0);
}

#[test]
fn deterministic_hash_state_matches_identical_runs() {
    fn trace() -> u64 {
        let mut uart: Uart16550<8> = Uart16550::new();
        let _ = uart.write_reg(REG_LCR, LCR_DLAB | LCR_WLS_MASK);
        let _ = uart.write_reg(REG_RBR_THR_DLL, 12);
        let _ = uart.write_reg(REG_LCR, LCR_WLS_MASK);
        let _ = uart.write_reg(REG_MCR, MCR_LOOP);
        let _ = uart.write_reg(REG_RBR_THR_DLL, b'F');
        let _ = uart.write_reg(REG_RBR_THR_DLL, b'X');
        uart.hash_state()
    }

    let h1 = trace();
    let h2 = trace();
    assert_eq!(h1, h2);
    assert_ne!(h1, 0);
}

#[test]
fn uart_loopback_works_through_console_device_trait() -> Result<(), Errno> {
    fn echo_roundtrip<C: ConsoleDevice + CharDevice>(
        con: &mut C,
        payload: &[u8],
    ) -> Result<usize, Errno> {
        assert!(con.poll_readiness().contains(PollFlags::POLLOUT));
        let written = con.write_console(payload)?;
        con.flush_console()?;
        Ok(written)
    }

    let mut uart: Uart16550<4> = Uart16550::new();
    uart.write_reg(REG_MCR, MCR_LOOP)?;
    assert_eq!(echo_roundtrip(&mut uart, b"OK!")?, 3);

    let mut buf = [0u8; 8];
    let n = CharDevice::read(&mut uart, &mut buf)?;
    assert_eq!(buf.get(..n), Some(b"OK!".as_slice()));
    assert_eq!(CharDevice::read(&mut uart, &mut buf), Err(Errno::Eagain));
    Ok(())
}

#[test]
fn iir_fifo_bits_lsr_thre_empty_and_overrun_cleared_on_char_read() -> Result<(), Errno> {
    let mut uart: Uart16550<4> = Uart16550::new();
    // Enabling FIFOs sets bits 7:6 (0xC0) in IIR.
    uart.write_reg(REG_IIR_FCR, FCR_FIFO_EN)?;
    assert_eq!(
        uart.read_reg(REG_IIR_FCR)? & ferrux_uart::IIR_FIFO_ENABLED,
        ferrux_uart::IIR_FIFO_ENABLED
    );

    // LSR_THRE is set ONLY when TX FIFO is completely empty (not merely non-full).
    assert_ne!(uart.read_reg(REG_LSR)? & LSR_THRE, 0);
    uart.write_reg(REG_RBR_THR_DLL, b'A')?;
    assert_eq!(uart.tx_len(), 1);
    assert_eq!(uart.read_reg(REG_LSR)? & LSR_THRE, 0);
    assert_eq!(uart.pop_tx(), Some(b'A'));
    assert_ne!(uart.read_reg(REG_LSR)? & LSR_THRE, 0);

    // Overrun flag is cleared by CharDevice::read as well as LSR read.
    let mut small: Uart16550<1> = Uart16550::new();
    assert!(small.push_rx(b'X'));
    assert!(!small.push_rx(b'Y'));
    assert!(small.is_overrun());
    let mut out = [0u8; 4];
    assert_eq!(CharDevice::read(&mut small, &mut out)?, 1);
    assert!(!small.is_overrun());
    assert!(!small.poll_readiness().contains(PollFlags::POLLERR));
    Ok(())
}
