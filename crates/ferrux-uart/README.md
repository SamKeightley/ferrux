# `ferrux-uart`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` 16550A UART register and FIFO model for serial console I/O.

## Features

- Line framing configuration (`baud_divisor`, 5–8 data bits, `None`/`Even`/`Odd` parity, 1 or 2 stop bits) via `LCR`/`DLAB`.
- `IER`, `IIR`/`FCR`, `LCR`, `MCR` (including `MCR_LOOP` loopback mode), `LSR` (`DR`, `OE`, `THRE`, `TEMT`), `MSR`, and `SCR` registers.
- Fixed-capacity TX/RX FIFOs (`DEFAULT_FIFO_CAP = 16`) with latched overrun error (`LSR_OE`) cleared on `LSR` read.
- Checked `write_reg` and `read_reg` returning `Err(Errno::Einval)` for invalid offsets (`>= 8`).
- Implements `ferrux_tty::{CharDevice, ConsoleDevice}` directly on `Uart16550<FIFO_CAP>` for non-blocking serial console binding (`POLLIN`, `POLLOUT`, `POLLERR`).
- Deterministic `Uart16550::hash_state` for simulation testing.
