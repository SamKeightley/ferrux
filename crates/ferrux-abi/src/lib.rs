#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Errno, Fd, Pid, Timespec, VirtAddr};

/// Linux `x86_64` system call numbers (`arch/x86/entry/syscalls/syscall_64.tbl`).
pub mod nr {
    pub const SYS_READ: u64 = 0;
    pub const SYS_WRITE: u64 = 1;
    pub const SYS_CLOSE: u64 = 3;
    pub const SYS_LSEEK: u64 = 8;
    pub const SYS_MMAP: u64 = 9;
    pub const SYS_MUNMAP: u64 = 11;
    pub const SYS_BRK: u64 = 12;
    pub const SYS_SCHED_YIELD: u64 = 24;
    pub const SYS_GETPID: u64 = 39;
    pub const SYS_EXIT: u64 = 60;
    pub const SYS_UNAME: u64 = 63;
    pub const SYS_CLOCK_GETTIME: u64 = 228;
    pub const SYS_OPENAT: u64 = 257;
}

/// Validated `openat` bitflags (`include/uapi/asm-generic/fcntl.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct OpenFlags {
    pub readable: bool,
    pub writable: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
}

impl OpenFlags {
    pub const O_RDONLY: u32 = 0;
    pub const O_WRONLY: u32 = 1;
    pub const O_RDWR: u32 = 2;
    pub const O_CREAT: u32 = 0o100;
    pub const O_TRUNC: u32 = 0o1000;
    pub const O_APPEND: u32 = 0o2000;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        let acc = raw & 0b11;
        let (readable, writable) = match acc {
            0 => (true, false),
            1 => (false, true),
            2 => (true, true),
            _ => return Err(Errno::Einval),
        };
        Ok(Self {
            readable,
            writable,
            create: (raw & Self::O_CREAT) != 0,
            truncate: (raw & Self::O_TRUNC) != 0,
            append: (raw & Self::O_APPEND) != 0,
        })
    }
}

/// Validated `mmap` page protection flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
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

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        if (raw & !0x7) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            read: (raw & Self::PROT_READ) != 0,
            write: (raw & Self::PROT_WRITE) != 0,
            exec: (raw & Self::PROT_EXEC) != 0,
        })
    }
}

/// `lseek` whence selector.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Whence {
    SeekSet,
    SeekCur,
    SeekEnd,
}

impl Whence {
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::SeekSet),
            1 => Ok(Self::SeekCur),
            2 => Ok(Self::SeekEnd),
            _ => Err(Errno::Einval),
        }
    }
}

/// Linux `clockid_t` subset.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ClockId {
    Realtime,
    Monotonic,
}

impl ClockId {
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            _ => Err(Errno::Einval),
        }
    }
}

/// Linux `struct new_utsname` (65-byte fixed fields, NUL-terminated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtsName {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
}

impl UtsName {
    #[must_use]
    pub fn deterministic_default() -> Self {
        Self {
            sysname: Self::padded(b"Linux"),
            nodename: Self::padded(b"ferrux"),
            release: Self::padded(b"6.12.0-ferrux-0.1"),
            version: Self::padded(b"#1 SMP DETERMINISTIC SAFE-RUST"),
            machine: Self::padded(b"x86_64"),
        }
    }

    fn padded(src: &[u8]) -> [u8; 65] {
        let mut buf = [0u8; 65];
        let limit = src.len().min(64);
        for (dst_slot, &b) in buf.iter_mut().zip(src.iter().take(limit)) {
            *dst_slot = b;
        }
        buf
    }
}

/// High-level typed Linux system call request entering the Sans-IO kernel core.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Decodes raw `x86_64` syscall number and register arguments into a typed `SyscallReq`.
///
/// For pointer-bearing syscalls (`SYS_WRITE`, `SYS_OPENAT`), scalar arguments and flags
/// are validated and an empty slice is returned because Ring-B (`HardwareSubstrate`) must
/// copy and bound-check user memory buffers without `unsafe` dereferences in Ring-A.
pub fn decode_syscall(nr: u64, args: [u64; 6]) -> Result<SyscallReq<'static>, Errno> {
    let [a0, a1, a2, _a3, _a4, _a5] = args;
    match nr {
        nr::SYS_READ => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            let len = usize::try_from(a2).map_err(|_| Errno::Einval)?;
            Ok(SyscallReq::Read { fd, len })
        }
        nr::SYS_WRITE => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            Ok(SyscallReq::Write { fd, data: &[] })
        }
        nr::SYS_CLOSE => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            Ok(SyscallReq::Close { fd })
        }
        nr::SYS_LSEEK => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            let offset = i64::from_le_bytes(a1.to_le_bytes());
            let whence = Whence::decode(u32::try_from(a2).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallReq::Lseek { fd, offset, whence })
        }
        nr::SYS_MMAP => {
            let prot = ProtFlags::decode(u32::try_from(a2).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallReq::MmapAnon {
                hint: VirtAddr(a0),
                len: a1,
                prot,
            })
        }
        nr::SYS_MUNMAP => Ok(SyscallReq::Munmap {
            addr: VirtAddr(a0),
            len: a1,
        }),
        nr::SYS_BRK => Ok(SyscallReq::Brk {
            new_brk: if a0 == 0 { None } else { Some(VirtAddr(a0)) },
        }),
        nr::SYS_SCHED_YIELD => Ok(SyscallReq::SchedYield),
        nr::SYS_GETPID => Ok(SyscallReq::GetPid),
        nr::SYS_EXIT => {
            let raw_status = u32::try_from(a0 & u64::from(u32::MAX)).map_err(|_| Errno::Einval)?;
            let status = i32::from_le_bytes(raw_status.to_le_bytes());
            Ok(SyscallReq::Exit { status })
        }
        nr::SYS_UNAME => Ok(SyscallReq::Uname),
        nr::SYS_CLOCK_GETTIME => {
            let clock = ClockId::decode(u32::try_from(a0).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallReq::ClockGetTime { clock })
        }
        nr::SYS_OPENAT => {
            let flags = OpenFlags::decode(u32::try_from(a2).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallReq::OpenAt { path: &[], flags })
        }
        _ => Err(Errno::Enosys),
    }
}

/// Typed Linux system call completion payload before ABI serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Declarative hardware command emitted by the pure Ring-A kernel core for Ring-B execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardwareEffect {
    SwitchAddressSpace { next_pid: Pid },
    FlushTlbRange { pid: Pid, start: VirtAddr, len: u64 },
    ConsoleWrite { bytes: [u8; 128], len: usize },
    HaltIfNoRunnableTasks,
}

/// Fixed-capacity inline batch of `HardwareEffect` items (zero heap allocation).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectBatch {
    items: [Option<HardwareEffect>; 4],
    len: usize,
}

impl EffectBatch {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None, None, None, None],
            len: 0,
        }
    }

    pub fn push(&mut self, effect: HardwareEffect) -> Result<(), Errno> {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(effect);
            self.len = self.len.saturating_add(1);
            Ok(())
        } else {
            Err(Errno::Enospc)
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &HardwareEffect> {
        self.items.iter().filter_map(Option::as_ref)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}
