# Tracker Fragment — `drivers/tty/tty_io.c`, `n_tty.c`, `pty.c`

- **Branch:** `feat/drivers-tty-pty-console`
- **Base:** `b59dab54e5619d8628715b46249c84e14568cd1e`
- **Crates Owned:** `crates/ferrux-tty`, `crates/ferrux-pty`, `crates/ferrux-uart`
- **Status:** Partial (unified character-device/console traits complete; `ferrux-kernel` / `ferrux-vfs` wiring pending)

## What Changed

- **`ferrux-tty`:** Added `device` module with shared `CharDevice`, `ConsoleDevice`, `TtyDevice` traits, Linux `poll` readiness/hangup flags, and `dev` major/minor constants (`/dev/console` 5:1, `/dev/ptmx` 5:2, `/dev/pts/N` 136:N). Added `Tty::poll_slave` / `Tty::poll_master`, implemented all three traits for `Tty`, added unit/integration tests, and added `README.md`.
- **`ferrux-pty`:** Added `ferrux-tty` dependency and re-exports, `From` conversions between `Winsize`/`WinSize` and `LineDiscipline`/`Termios`, and borrowed endpoint adapters `PtyMaster` (`CharDevice` + `TtyDevice`) and `PtySlave` (`CharDevice` + `ConsoleDevice` + `TtyDevice`). Added unit/integration tests and `README.md`.
- **`ferrux-uart`:** Added `ferrux-tty` dependency and re-exports, and implemented `CharDevice` + `ConsoleDevice` on `Uart16550<FIFO_CAP>` with loopback awareness and `POLLIN`/`POLLOUT`/`POLLERR` reporting. Added unit/integration tests and `README.md`.

## Remaining `ferrux-kernel` / `ferrux-vfs` Wiring Steps

1. Add `ferrux-tty`, `ferrux-pty`, and `ferrux-uart` dependencies in `crates/ferrux-kernel/Cargo.toml` (and/or `ferrux-vfs`).
2. Replace the fixed console ring buffer path in `ferrux-vfs` (`InodeKind::DevConsole`) with a `ConsoleDevice` backend backed by `Tty` or `Uart16550`.
3. Register `/dev/ptmx` (`5:2`) and `/dev/pts/N` (`136:N`) character-device nodes backed by `PtyMux::master` / `PtyMux::slave`.
4. Dispatch `SYS_ioctl` for console/PTY FDs through `CharDevice::ioctl_char` (plus `TIOCGPTN` / `TIOCSPTLCK` via `PtyMux::ioctl_scalar`).
5. Route `TtySignal` (`Interrupt`, `Quit`, `Suspend`) from `Tty::master_write` to the foreground process group once job control / signal delivery is wired in `ferrux-kernel`.
