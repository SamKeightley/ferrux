# `ferrux-pty`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]` PTY master/slave multiplexer model (`/dev/ptmx` and `/dev/pts/N`) corresponding to Linux `drivers/tty/pty.c`.

## Features

- Fixed-capacity `PtyMux` (`MAX_PTYS = 16`) with generational `PtyHandle` allocation and release.
- Lock state (`TIOCSPTLCK`), PTY index query (`TIOCGPTN`), window size (`TIOCGWINSZ` / `TIOCSWINSZ`), and `FIONREAD` ioctl support.
- Bidirectional bounded ring buffers (`PTY_BUF_SIZE = 256`) with canonical (`ICANON`), `ECHO`, `ICRNL`, `ONLCR`, and `OCRNL` line discipline flags.
- Peer-close semantics (`EIO`, EOF, and `POLLHUP`) and deterministic `PtyMux::hash_state`.
- Unified `ferrux-tty` trait adapters: `PtyMux::master(handle)` (`PtyMaster`) implements `CharDevice` and `TtyDevice`; `PtyMux::slave(handle)` (`PtySlave`) implements `CharDevice`, `ConsoleDevice`, and `TtyDevice`.
- Lossless `From` conversions between `Winsize`/`WinSize` and `LineDiscipline`/`Termios`.
