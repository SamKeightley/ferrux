# Tracker Fragment: I/O Multiplexing (`ferrux-epoll`, `ferrux-io-uring`)

Branch: `feat/io-uring-epoll-readiness` (base `b59dab54e5619d8628715b46249c84e14568cd1e`).

| Linux File | Ferrux Crate | Status | Notes |
|---|---|---|---|
| `fs/eventpoll.c` (`epoll`) | `crates/ferrux-epoll` | Partial (hardened; kernel wiring pending) | Added `readiness` module (`ReadinessSourceKind`, `ReadinessSnapshot`, `ReadinessSource`, `ReadinessProvider`, `EpollNotification`, `pipe_readiness`, `socket_readiness`, `eventfd_readiness`, `tty_readiness`), `EpollInstance::{poll_with_provider, would_trigger, notify_fd}`, and `EpollTable::{poll_with_provider, notify_fd}` for deterministic, non-lossy push/pull readiness notifications. |
| `io_uring/io_uring.c` | `crates/ferrux-io-uring` | Partial (hardened; unwired) | Added `IOSQE_*` flag constants, `IoUringOpcode::requires_fd`, `IoUringSqe::validate_for_dispatch`, `IoUringCqe::{new, ok, from_errno}`, `IoUringDispatcher`, `IoUring::{submit_validated, submit_validated_batch, dispatch_batch, verify_invariants, peek_sqe, peek_cqe}` and capacity/state helpers. Still unwired in `ferrux-kernel`. |
