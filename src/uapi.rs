// SPDX-License-Identifier: GPL-2.0-only
//! Linux UAPI types, validated capability flags, and declarative hardware effects.
//!
//! All kernel policy layers consume these strongly typed values rather than raw
//! integers or untyped pointer arguments. `unsafe_code` stays forbidden.

use crate::errno::Errno;

/// Standard 4 KiB architectural page size.
pub const PAGE_SIZE: u64 = 4096;
/// Bitmask for checking 4 KiB page alignment.
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;

/// Linux `x86_64` system call numbers (`arch/x86/entry/syscalls/syscall_64.tbl`).
pub mod nr {
    pub const SYS_READ: u64 = 0;
    pub const SYS_WRITE: u64 = 1;
    pub const SYS_CLOSE: u64 = 3;
    pub const SYS_LSEEK: u64 = 8;
    pub const SYS_MMAP: u64 = 9;
    pub const SYS_MPROTECT: u64 = 10;
    pub const SYS_MUNMAP: u64 = 11;
    pub const SYS_BRK: u64 = 12;
    pub const SYS_SCHED_YIELD: u64 = 24;
    pub const SYS_GETPID: u64 = 39;
    pub const SYS_EXECVE: u64 = 59;
    pub const SYS_EXIT: u64 = 60;
    pub const SYS_WAIT4: u64 = 61;
    pub const SYS_UNAME: u64 = 63;
    pub const SYS_CLOCK_GETTIME: u64 = 228;
    pub const SYS_EXIT_GROUP: u64 = 231;
    pub const SYS_OPENAT: u64 = 257;
    pub const SYS_DUP3: u64 = 292;
    pub const SYS_PIPE2: u64 = 293;
    pub const SYS_GETRANDOM: u64 = 318;
}

/// Canonical process identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Pid(pub u32);

/// Per-process file descriptor index.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Fd(pub u32);

/// POSIX user identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Uid(pub u32);

/// POSIX group identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Gid(pub u32);

/// Validated canonical virtual address.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VirtAddr(pub u64);

impl VirtAddr {
    /// True when the address is aligned to [`PAGE_SIZE`].
    #[must_use]
    pub const fn is_page_aligned(self) -> bool {
        (self.0 & PAGE_MASK) == 0
    }

    /// Checked addition returning `None` on overflow.
    #[must_use]
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Aligns upward to the next [`PAGE_SIZE`] boundary using checked math.
    #[must_use]
    pub const fn align_up_page(self) -> Option<Self> {
        match self.0.checked_add(PAGE_MASK) {
            Some(v) => Some(Self(v & !PAGE_MASK)),
            None => None,
        }
    }
}

/// Monotonic deterministic logical kernel timestamp in nanoseconds.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LogicalTick(pub u64);

/// Linux ABI `struct timespec` representation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Timespec {
    pub tv_sec: u64,
    pub tv_nsec: u64,
}

impl Timespec {
    /// Convert total nanoseconds into `(tv_sec, tv_nsec)`.
    #[must_use]
    pub const fn from_nanos(total_ns: u64) -> Self {
        Self {
            tv_sec: match total_ns.checked_div(1_000_000_000) {
                Some(s) => s,
                None => 0,
            },
            tv_nsec: match total_ns.checked_rem(1_000_000_000) {
                Some(ns) => ns,
                None => 0,
            },
        }
    }
}

/// Validated `openat` bitflags (`include/uapi/asm-generic/fcntl.h`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenFlags {
    pub readable: bool,
    pub writable: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    pub cloexec: bool,
}

impl OpenFlags {
    pub const O_RDONLY: u32 = 0;
    pub const O_WRONLY: u32 = 1;
    pub const O_RDWR: u32 = 2;
    pub const O_CREAT: u32 = 0o100;
    pub const O_TRUNC: u32 = 0o1000;
    pub const O_APPEND: u32 = 0o2000;
    pub const O_CLOEXEC: u32 = 0o2_000_000;

    /// Decode raw POSIX open flags into a validated struct.
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        let acc = raw & 0b11;
        let (readable, writable) = match acc {
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return Err(Errno::Inval),
        };
        Ok(Self {
            readable,
            writable,
            create: (raw & Self::O_CREAT) != 0,
            truncate: (raw & Self::O_TRUNC) != 0,
            append: (raw & Self::O_APPEND) != 0,
            cloexec: (raw & Self::O_CLOEXEC) != 0,
        })
    }
}

/// Validated `mmap`/`mprotect` page protection flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtFlags {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl ProtFlags {
    pub const PROT_NONE: u32 = 0x0;
    pub const PROT_READ: u32 = 0x1;
    pub const PROT_WRITE: u32 = 0x2;
    pub const PROT_EXEC: u32 = 0x4;

    /// Decode raw protection bits, rejecting unknown flags with `EINVAL`.
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        if (raw & !0x7) != 0 {
            return Err(Errno::Inval);
        }
        Ok(Self {
            read: (raw & Self::PROT_READ) != 0,
            write: (raw & Self::PROT_WRITE) != 0,
            exec: (raw & Self::PROT_EXEC) != 0,
        })
    }
}

/// `lseek` whence selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Whence {
    SeekSet,
    SeekCur,
    SeekEnd,
}

impl Whence {
    /// Decode raw POSIX `whence` value.
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::SeekSet),
            1 => Ok(Self::SeekCur),
            2 => Ok(Self::SeekEnd),
            _ => Err(Errno::Inval),
        }
    }
}

/// Linux `clockid_t` subset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockId {
    Realtime,
    Monotonic,
}

impl ClockId {
    /// Decode raw `clockid_t`.
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            _ => Err(Errno::Inval),
        }
    }
}

/// Linux `struct new_utsname` (65-byte fixed NUL-terminated fields).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UtsName {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
}

impl UtsName {
    /// Deterministic default identity returned by `uname`.
    #[must_use]
    pub fn deterministic_default() -> Self {
        Self {
            sysname: Self::padded(b"Linux"),
            nodename: Self::padded(b"ferrux"),
            release: Self::padded(b"7.4.0-ferrux"),
            version: Self::padded(b"#1 SMP DETERMINISTIC SAFE-RUST"),
            machine: Self::padded(b"x86_64"),
        }
    }

    fn padded(src: &[u8]) -> [u8; 65] {
        let mut buf = [0u8; 65];
        let limit = src.len().min(64);
        for (dst, &b) in buf.iter_mut().zip(src.iter().take(limit)) {
            *dst = b;
        }
        buf
    }
}

/// High-level typed Linux system call request entering the Sans-IO kernel core.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyscallReq<'a> {
    Read {
        fd: Fd,
        len: usize,
    },
    Write {
        fd: Fd,
        data: &'a [u8],
    },
    OpenAt {
        path: &'a [u8],
        flags: OpenFlags,
    },
    Close {
        fd: Fd,
    },
    Lseek {
        fd: Fd,
        offset: i64,
        whence: Whence,
    },
    MmapAnon {
        hint: VirtAddr,
        len: u64,
        prot: ProtFlags,
    },
    Mprotect {
        addr: VirtAddr,
        len: u64,
        prot: ProtFlags,
    },
    Munmap {
        addr: VirtAddr,
        len: u64,
    },
    Brk {
        new_brk: Option<VirtAddr>,
    },
    SchedYield,
    GetPid,
    Uname,
    ClockGetTime {
        clock: ClockId,
    },
    Exit {
        status: i32,
    },
}

/// Typed Linux system call completion payload before ABI serialization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyscallResp {
    Count(usize),
    ReadData { bytes: [u8; 256], len: usize },
    Fd(Fd),
    Offset(u64),
    Addr(VirtAddr),
    Pid(Pid),
    Uts(UtsName),
    Time(Timespec),
    Unit,
    Exited { pid: Pid, status: i32 },
}

/// Declarative hardware command emitted by the pure Ring-A kernel core.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HardwareEffect {
    SwitchAddressSpace { next_pid: Pid },
    FlushTlbRange { pid: Pid, start: VirtAddr, len: u64 },
    ConsoleWrite { bytes: [u8; 128], len: usize },
    HaltIfNoRunnableTasks,
}

/// Fixed-capacity inline batch of [`HardwareEffect`] items (zero heap allocation).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EffectBatch {
    items: [Option<HardwareEffect>; 4],
    len: usize,
}

impl EffectBatch {
    /// Create an empty effect batch.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None, None, None, None],
            len: 0,
        }
    }

    /// Append an effect if capacity remains.
    pub fn push(&mut self, effect: HardwareEffect) -> Result<(), Errno> {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(effect);
            self.len = self.len.saturating_add(1);
            Ok(())
        } else {
            Err(Errno::Nospc)
        }
    }

    /// Iterate emitted effects in deterministic insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &HardwareEffect> {
        self.items.iter().filter_map(Option::as_ref)
    }

    /// Number of queued effects.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when no effects are queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_flags_and_alignment_validate_cleanly() {
        assert!(VirtAddr(0x4000).is_page_aligned());
        assert!(!VirtAddr(0x4001).is_page_aligned());
        assert_eq!(VirtAddr(0x4001).align_up_page(), Some(VirtAddr(0x5000)));
        assert_eq!(
            OpenFlags::decode(OpenFlags::O_RDWR | OpenFlags::O_CREAT).map(|f| f.create),
            Ok(true)
        );
        assert_eq!(OpenFlags::decode(3), Err(Errno::Inval));
        assert_eq!(ProtFlags::decode(0x8), Err(Errno::Inval));
        assert_eq!(Whence::decode(9), Err(Errno::Inval));
        assert_eq!(ClockId::decode(1), Ok(ClockId::Monotonic));
        assert_eq!(
            Timespec::from_nanos(2_500_000_000),
            Timespec {
                tv_sec: 2,
                tv_nsec: 500_000_000
            }
        );
    }
}
