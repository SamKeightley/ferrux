# `ferrux-tty`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` line-disciplined TTY state machine corresponding to Linux `drivers/tty/tty_io.c` and `n_tty.c`.

## Features

- Bounded power-of-two ring buffers (`TTY_BUF_SIZE = 256`) and fixed-capacity `TtyTable` (`MAX_TTYS = 16`).
- Linux UAPI-compatible `Termios`, `WinSize`, `iflag`, `oflag`, `cflag`, `lflag`, `cc`, and ioctl constants (`TCGETS`, `TCSETS`, `TIOCGWINSZ`, `TIOCSWINSZ`, `FIONREAD`).
- Canonical (`ICANON`) line editing (`VERASE`, `VKILL`, `VEOF`), raw mode (`cfmakeraw`), `ECHO` / `ECHOE` / `ECHONL`, `ISIG` (`Interrupt`, `Quit`, `Suspend`), and CR/LF input/output translations.
- Shared `CharDevice`, `ConsoleDevice`, and `TtyDevice` traits (`ferrux_tty::device`), `poll` readiness/hangup flags, and `dev` major/minor constants (`/dev/console`, `/dev/ptmx`, `/dev/pts/N`).
- Deterministic `hash_state` and `verify_invariants` hooks for simulation testing.

## Usage

`Tty` implements `CharDevice`, `ConsoleDevice`, and `TtyDevice` on the slave side so `ferrux-vfs` and `ferrux-kernel` can bind `/dev/console` directly through the shared trait surface.
