//! Multi-futex wait semantics (`futex_waitv(2)`).

use ferrux_types::{Errno, Pid};

use crate::{FutexKey, FutexTable};

/// Maximum number of entries allowed in a single `futex_waitv` call (`FUTEX_WAITV_MAX`).
pub const FUTEX_WAITV_MAX: usize = 128;

/// Single futex descriptor passed to `futex_waitv`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct FutexWaitvEntry {
    pub key: FutexKey,
    pub current_val: u32,
    pub expected_val: u32,
    pub flags: u32,
}

/// Validates and registers a batch of `futex_waitv` entries for `pid`.
///
/// Linux `futex_waitv(2)` semantics:
/// - Empty slices or slices larger than `FUTEX_WAITV_MAX` return `Errno::Einval`.
/// - All entries are validated for 4-byte alignment and non-zero flags rejection (`Einval`).
/// - If any entry's `current_val != expected_val`, returns `Errno::Eagain` without
///   leaving any partial waiter state.
/// - Because `FutexTable` indexes one waiter slot per `(pid)` in `wait()`, the primary
///   key `entries[0]` is registered after verifying all entries match; callers may wake
///   the task on any matched key via [`cancel_waitv`].
pub fn futex_waitv(
    table: &mut FutexTable,
    pid: Pid,
    entries: &[FutexWaitvEntry],
) -> Result<usize, Errno> {
    if entries.is_empty() || entries.len() > FUTEX_WAITV_MAX {
        return Err(Errno::Einval);
    }

    for entry in entries {
        if !entry.key.is_aligned() || entry.flags != 0 {
            return Err(Errno::Einval);
        }
    }

    for entry in entries {
        if entry.current_val != entry.expected_val {
            return Err(Errno::Eagain);
        }
    }

    let primary = entries.first().ok_or(Errno::Einval)?;
    table.wait(primary.key, pid, primary.current_val, primary.expected_val)?;
    Ok(entries.len())
}

/// Cancels a pending `futex_waitv` waiter when any watched futex wakes or times out.
pub fn cancel_waitv(table: &mut FutexTable, pid: Pid) -> bool {
    table.cancel_waiter(pid)
}
