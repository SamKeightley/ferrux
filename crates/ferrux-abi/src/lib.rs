#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{Errno, Fd, Pid, Timespec, VirtAddr};

/// Linux `x86_64` system call numbers (`arch/x86/entry/syscalls/syscall_64.tbl`).
pub mod nr {
    pub const SYS_READ: u64 = 0;
    pub const SYS_WRITE: u64 = 1;
    pub const SYS_CLOSE: u64 = 3;
    pub const SYS_FSTAT: u64 = 5;
    pub const SYS_LSEEK: u64 = 8;
    pub const SYS_MMAP: u64 = 9;
    pub const SYS_MPROTECT: u64 = 10;
    pub const SYS_MUNMAP: u64 = 11;
    pub const SYS_BRK: u64 = 12;
    pub const SYS_RT_SIGACTION: u64 = 13;
    pub const SYS_RT_SIGPROCMASK: u64 = 14;
    pub const SYS_IOCTL: u64 = 16;
    pub const SYS_SCHED_YIELD: u64 = 24;
    pub const SYS_DUP: u64 = 32;
    pub const SYS_DUP2: u64 = 33;
    pub const SYS_NANOSLEEP: u64 = 35;
    pub const SYS_GETPID: u64 = 39;
    pub const SYS_CLONE: u64 = 56;
    pub const SYS_FORK: u64 = 57;
    pub const SYS_EXECVE: u64 = 59;
    pub const SYS_EXIT: u64 = 60;
    pub const SYS_WAIT4: u64 = 61;
    pub const SYS_KILL: u64 = 62;
    pub const SYS_UNAME: u64 = 63;
    pub const SYS_FCNTL: u64 = 72;
    pub const SYS_GETCWD: u64 = 79;
    pub const SYS_CHDIR: u64 = 80;
    pub const SYS_GETUID: u64 = 102;
    pub const SYS_SETPGID: u64 = 109;
    pub const SYS_GETPPID: u64 = 110;
    pub const SYS_GETPGID: u64 = 121;
    pub const SYS_ARCH_PRCTL: u64 = 158;
    pub const SYS_FUTEX: u64 = 202;
    pub const SYS_CLOCK_GETTIME: u64 = 228;
    pub const SYS_EXIT_GROUP: u64 = 231;
    pub const SYS_OPENAT: u64 = 257;
    pub const SYS_DUP3: u64 = 292;
    pub const SYS_PIPE2: u64 = 293;
    pub const SYS_GETRANDOM: u64 = 318;
}

/// Linux `x86_64` `ioctl` request constants (`include/uapi/asm-generic/ioctls.h`).
pub mod ioctl {
    pub const TCGETS: u64 = 0x5401;
    pub const TIOCGWINSZ: u64 = 0x5413;
    pub const FIONREAD: u64 = 0x541B;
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
    pub const O_CLOEXEC: u32 = 0o2_000_000;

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

/// Phase 1 validated `openat` bitflags including `O_CLOEXEC` with strict unknown-bit rejection.
///
/// Kept distinct from [`OpenFlags`] so existing Phase 0 struct literals in downstream crates
/// remain unchanged.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct OpenFlagsP1 {
    pub readable: bool,
    pub writable: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    pub cloexec: bool,
}

impl OpenFlagsP1 {
    const KNOWN_MASK: u32 =
        0b11 | OpenFlags::O_CREAT | OpenFlags::O_TRUNC | OpenFlags::O_APPEND | OpenFlags::O_CLOEXEC;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        if (raw & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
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
            create: (raw & OpenFlags::O_CREAT) != 0,
            truncate: (raw & OpenFlags::O_TRUNC) != 0,
            append: (raw & OpenFlags::O_APPEND) != 0,
            cloexec: (raw & OpenFlags::O_CLOEXEC) != 0,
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

/// Validated `mprotect` page protection flags (`include/uapi/asm-generic/mman-common.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MprotectFlags {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl MprotectFlags {
    pub const PROT_NONE: u32 = ProtFlags::PROT_NONE;
    pub const PROT_READ: u32 = ProtFlags::PROT_READ;
    pub const PROT_WRITE: u32 = ProtFlags::PROT_WRITE;
    pub const PROT_EXEC: u32 = ProtFlags::PROT_EXEC;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        let prot = match ProtFlags::decode(raw) {
            Ok(p) => p,
            Err(e) => return Err(e),
        };
        Ok(Self {
            read: prot.read,
            write: prot.write,
            exec: prot.exec,
        })
    }

    #[must_use]
    pub const fn into_prot_flags(self) -> ProtFlags {
        ProtFlags {
            read: self.read,
            write: self.write,
            exec: self.exec,
        }
    }
}

/// Validated `fcntl` command subset (`include/uapi/asm-generic/fcntl.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FcntlCmd {
    DupFd,
    GetFd,
    SetFd,
    GetFl,
    SetFl,
    DupFdCloexec,
}

impl FcntlCmd {
    pub const F_DUPFD: u32 = 0;
    pub const F_GETFD: u32 = 1;
    pub const F_SETFD: u32 = 2;
    pub const F_GETFL: u32 = 3;
    pub const F_SETFL: u32 = 4;
    pub const F_DUPFD_CLOEXEC: u32 = 1030;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            Self::F_DUPFD => Ok(Self::DupFd),
            Self::F_GETFD => Ok(Self::GetFd),
            Self::F_SETFD => Ok(Self::SetFd),
            Self::F_GETFL => Ok(Self::GetFl),
            Self::F_SETFL => Ok(Self::SetFl),
            Self::F_DUPFD_CLOEXEC => Ok(Self::DupFdCloexec),
            _ => Err(Errno::Einval),
        }
    }
}

/// Validated `arch_prctl` operation codes (`arch/x86/include/uapi/asm/prctl.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ArchPrctlCode {
    SetGs,
    SetFs,
    GetFs,
    GetGs,
}

impl ArchPrctlCode {
    pub const ARCH_SET_GS: u32 = 0x1001;
    pub const ARCH_SET_FS: u32 = 0x1002;
    pub const ARCH_GET_FS: u32 = 0x1003;
    pub const ARCH_GET_GS: u32 = 0x1004;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            Self::ARCH_SET_GS => Ok(Self::SetGs),
            Self::ARCH_SET_FS => Ok(Self::SetFs),
            Self::ARCH_GET_FS => Ok(Self::GetFs),
            Self::ARCH_GET_GS => Ok(Self::GetGs),
            _ => Err(Errno::Einval),
        }
    }
}

/// Validated `dup3` flags (`O_CLOEXEC` only).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Dup3Flags {
    pub cloexec: bool,
}

impl Dup3Flags {
    pub const O_CLOEXEC: u32 = OpenFlags::O_CLOEXEC;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        if (raw & !Self::O_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            cloexec: (raw & Self::O_CLOEXEC) != 0,
        })
    }
}

/// Validated `pipe2` flags (`O_NONBLOCK` and `O_CLOEXEC`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Pipe2Flags {
    pub nonblock: bool,
    pub cloexec: bool,
}

impl Pipe2Flags {
    pub const O_NONBLOCK: u32 = 0o4000;
    pub const O_CLOEXEC: u32 = OpenFlags::O_CLOEXEC;
    const KNOWN_MASK: u32 = Self::O_NONBLOCK | Self::O_CLOEXEC;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        if (raw & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            nonblock: (raw & Self::O_NONBLOCK) != 0,
            cloexec: (raw & Self::O_CLOEXEC) != 0,
        })
    }
}

/// Validated `getrandom` flags (`include/uapi/linux/random.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct GetRandomFlags {
    pub nonblock: bool,
    pub random: bool,
    pub insecure: bool,
}

impl GetRandomFlags {
    pub const GRND_NONBLOCK: u32 = 0x1;
    pub const GRND_RANDOM: u32 = 0x2;
    pub const GRND_INSECURE: u32 = 0x4;
    const KNOWN_MASK: u32 = Self::GRND_NONBLOCK | Self::GRND_RANDOM | Self::GRND_INSECURE;

    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        if (raw & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (raw & Self::GRND_RANDOM) != 0 && (raw & Self::GRND_INSECURE) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            nonblock: (raw & Self::GRND_NONBLOCK) != 0,
            random: (raw & Self::GRND_RANDOM) != 0,
            insecure: (raw & Self::GRND_INSECURE) != 0,
        })
    }
}

/// `lseek` whence selector.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Whence {
    SeekSet,
    SeekCur,
    SeekEnd,
    SeekData,
    SeekHole,
}

impl Whence {
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::SeekSet),
            1 => Ok(Self::SeekCur),
            2 => Ok(Self::SeekEnd),
            3 => Ok(Self::SeekData),
            4 => Ok(Self::SeekHole),
            _ => Err(Errno::Einval),
        }
    }
}

/// Linux `clockid_t` subset (`include/uapi/linux/time.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ClockId {
    Realtime,
    Monotonic,
    MonotonicRaw,
    RealtimeCoarse,
    MonotonicCoarse,
    Boottime,
}

impl ClockId {
    pub const fn decode(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            4 => Ok(Self::MonotonicRaw),
            5 => Ok(Self::RealtimeCoarse),
            6 => Ok(Self::MonotonicCoarse),
            7 => Ok(Self::Boottime),
            _ => Err(Errno::Einval),
        }
    }
}

/// Linux `struct new_utsname` (6 × 65-byte = 390-byte fixed fields, NUL-terminated).
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtsName {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domainname: [u8; 65],
}

impl UtsName {
    #[must_use]
    pub fn deterministic_default() -> Self {
        Self {
            sysname: Self::padded(b"Linux"),
            nodename: Self::padded(b"ferrux"),
            release: Self::padded(b"7.4.0-ferrux"),
            version: Self::padded(b"#1 SMP DETERMINISTIC SAFE-RUST"),
            machine: Self::padded(b"x86_64"),
            domainname: Self::padded(b"(none)"),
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

/// Phase 1 typed Linux system call request keeping Phase 0 [`SyscallReq`] stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallPhase1Req {
    Fstat {
        fd: Fd,
    },
    Mprotect {
        addr: VirtAddr,
        len: u64,
        prot: MprotectFlags,
    },
    Ioctl {
        fd: Fd,
        request: u64,
        arg: u64,
    },
    Nanosleep {
        req_ptr: VirtAddr,
        rem_ptr: Option<VirtAddr>,
    },
    Execve {
        path_ptr: VirtAddr,
        argv_ptr: VirtAddr,
        envp_ptr: VirtAddr,
    },
    Wait4 {
        pid: i32,
        status_ptr: Option<VirtAddr>,
        options: u32,
        rusage_ptr: Option<VirtAddr>,
    },
    Kill {
        pid: i32,
        sig: i32,
    },
    Fcntl {
        fd: Fd,
        cmd: FcntlCmd,
        arg: u64,
    },
    Getcwd {
        buf_ptr: VirtAddr,
        size: usize,
    },
    Chdir {
        path_ptr: VirtAddr,
    },
    Getuid,
    ArchPrctl {
        code: ArchPrctlCode,
        addr: u64,
    },
    ExitGroup {
        status: i32,
    },
    Dup3 {
        oldfd: Fd,
        newfd: Fd,
        flags: Dup3Flags,
    },
    Pipe2 {
        fds_ptr: VirtAddr,
        flags: Pipe2Flags,
    },
    Getrandom {
        buf_ptr: VirtAddr,
        len: usize,
        flags: GetRandomFlags,
    },
}

fn decode_low_i32(raw: u64) -> Result<i32, Errno> {
    let low = u32::try_from(raw & u64::from(u32::MAX)).map_err(|_| Errno::Einval)?;
    Ok(i32::from_le_bytes(low.to_le_bytes()))
}

/// Decodes raw `x86_64` Phase 1 syscall number and register arguments into [`SyscallPhase1Req`].
///
/// Pointer arguments are preserved as opaque [`VirtAddr`] values for Ring-B validation and copy-in/out;
/// Ring-A performs zero `unsafe` dereferences.
pub fn decode_syscall_p1(nr: u64, args: [u64; 6]) -> Result<SyscallPhase1Req, Errno> {
    let [a0, a1, a2, a3, _a4, _a5] = args;
    match nr {
        nr::SYS_FSTAT => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            Ok(SyscallPhase1Req::Fstat { fd })
        }
        nr::SYS_MPROTECT => {
            let prot = MprotectFlags::decode(u32::try_from(a2).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallPhase1Req::Mprotect {
                addr: VirtAddr(a0),
                len: a1,
                prot,
            })
        }
        nr::SYS_IOCTL => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            Ok(SyscallPhase1Req::Ioctl {
                fd,
                request: a1,
                arg: a2,
            })
        }
        nr::SYS_NANOSLEEP => Ok(SyscallPhase1Req::Nanosleep {
            req_ptr: VirtAddr(a0),
            rem_ptr: if a1 == 0 { None } else { Some(VirtAddr(a1)) },
        }),
        nr::SYS_EXECVE => Ok(SyscallPhase1Req::Execve {
            path_ptr: VirtAddr(a0),
            argv_ptr: VirtAddr(a1),
            envp_ptr: VirtAddr(a2),
        }),
        nr::SYS_WAIT4 => {
            let pid = decode_low_i32(a0)?;
            let options = u32::try_from(a2).map_err(|_| Errno::Einval)?;
            Ok(SyscallPhase1Req::Wait4 {
                pid,
                status_ptr: if a1 == 0 { None } else { Some(VirtAddr(a1)) },
                options,
                rusage_ptr: if a3 == 0 { None } else { Some(VirtAddr(a3)) },
            })
        }
        nr::SYS_KILL => {
            let pid = decode_low_i32(a0)?;
            let sig = decode_low_i32(a1)?;
            Ok(SyscallPhase1Req::Kill { pid, sig })
        }
        nr::SYS_FCNTL => {
            let fd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            let cmd = FcntlCmd::decode(u32::try_from(a1).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallPhase1Req::Fcntl { fd, cmd, arg: a2 })
        }
        nr::SYS_GETCWD => {
            let size = usize::try_from(a1).map_err(|_| Errno::Einval)?;
            Ok(SyscallPhase1Req::Getcwd {
                buf_ptr: VirtAddr(a0),
                size,
            })
        }
        nr::SYS_CHDIR => Ok(SyscallPhase1Req::Chdir {
            path_ptr: VirtAddr(a0),
        }),
        nr::SYS_GETUID => Ok(SyscallPhase1Req::Getuid),
        nr::SYS_ARCH_PRCTL => {
            let code = ArchPrctlCode::decode(u32::try_from(a0).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallPhase1Req::ArchPrctl { code, addr: a1 })
        }
        nr::SYS_EXIT_GROUP => {
            let status = decode_low_i32(a0)?;
            Ok(SyscallPhase1Req::ExitGroup { status })
        }
        nr::SYS_DUP3 => {
            let oldfd = Fd(u32::try_from(a0).map_err(|_| Errno::Ebadf)?);
            let newfd = Fd(u32::try_from(a1).map_err(|_| Errno::Ebadf)?);
            let flags = Dup3Flags::decode(u32::try_from(a2).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallPhase1Req::Dup3 {
                oldfd,
                newfd,
                flags,
            })
        }
        nr::SYS_PIPE2 => {
            let flags = Pipe2Flags::decode(u32::try_from(a1).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallPhase1Req::Pipe2 {
                fds_ptr: VirtAddr(a0),
                flags,
            })
        }
        nr::SYS_GETRANDOM => {
            let len = usize::try_from(a1).map_err(|_| Errno::Einval)?;
            let flags = GetRandomFlags::decode(u32::try_from(a2).map_err(|_| Errno::Einval)?)?;
            Ok(SyscallPhase1Req::Getrandom {
                buf_ptr: VirtAddr(a0),
                len,
                flags,
            })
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
    SetFsBase { addr: u64 },
    SetGsBase { addr: u64 },
    HaltIfNoRunnableTasks,
}

/// Maximum number of inline [`HardwareEffect`] entries in an [`EffectBatch`].
pub const EFFECT_BATCH_CAPACITY: usize = 16;

/// Fixed-capacity inline batch of `HardwareEffect` items (zero heap allocation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectBatch {
    items: [Option<HardwareEffect>; EFFECT_BATCH_CAPACITY],
    len: usize,
}

impl Default for EffectBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl EffectBatch {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [const { None }; EFFECT_BATCH_CAPACITY],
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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_whence_decode_bounds_and_panic_free() {
        let raw: u32 = kani::any();
        let res = Whence::decode(raw);
        match raw {
            0 => kani::assert(res == Ok(Whence::SeekSet), "0 must decode to SeekSet"),
            1 => kani::assert(res == Ok(Whence::SeekCur), "1 must decode to SeekCur"),
            2 => kani::assert(res == Ok(Whence::SeekEnd), "2 must decode to SeekEnd"),
            3 => kani::assert(res == Ok(Whence::SeekData), "3 must decode to SeekData"),
            4 => kani::assert(res == Ok(Whence::SeekHole), "4 must decode to SeekHole"),
            _ => kani::assert(
                res == Err(Errno::Einval),
                "out-of-range whence must return Einval",
            ),
        }
    }

    #[kani::proof]
    fn proof_clock_id_decode_bounds_and_panic_free() {
        let raw: u32 = kani::any();
        let res = ClockId::decode(raw);
        match raw {
            0 => kani::assert(res == Ok(ClockId::Realtime), "0 must decode to Realtime"),
            1 => kani::assert(res == Ok(ClockId::Monotonic), "1 must decode to Monotonic"),
            4 => kani::assert(
                res == Ok(ClockId::MonotonicRaw),
                "4 must decode to MonotonicRaw",
            ),
            5 => kani::assert(
                res == Ok(ClockId::RealtimeCoarse),
                "5 must decode to RealtimeCoarse",
            ),
            6 => kani::assert(
                res == Ok(ClockId::MonotonicCoarse),
                "6 must decode to MonotonicCoarse",
            ),
            7 => kani::assert(res == Ok(ClockId::Boottime), "7 must decode to Boottime"),
            _ => kani::assert(
                res == Err(Errno::Einval),
                "invalid clockid must return Einval",
            ),
        }
    }

    #[kani::proof]
    fn proof_decode_syscall_panic_free_and_bounds() {
        let syscall_nr: u64 = kani::any();
        let args: [u64; 6] = [
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        ];
        let res = decode_syscall(syscall_nr, args);

        let is_known = matches!(
            syscall_nr,
            nr::SYS_READ
                | nr::SYS_WRITE
                | nr::SYS_CLOSE
                | nr::SYS_LSEEK
                | nr::SYS_MMAP
                | nr::SYS_MUNMAP
                | nr::SYS_BRK
                | nr::SYS_SCHED_YIELD
                | nr::SYS_GETPID
                | nr::SYS_EXIT
                | nr::SYS_UNAME
                | nr::SYS_CLOCK_GETTIME
                | nr::SYS_OPENAT
        );

        if !is_known {
            kani::assert(
                res == Err(Errno::Enosys),
                "unknown syscall nr must return Enosys",
            );
            return;
        }

        if let Ok(req) = res {
            match req {
                SyscallReq::Read { fd, .. } => {
                    kani::assert(u64::from(fd.0) == args[0], "SYS_READ fd must fit u32");
                }
                SyscallReq::Write { fd, data } => {
                    kani::assert(u64::from(fd.0) == args[0], "SYS_WRITE fd must fit u32");
                    kani::assert(data.is_empty(), "SYS_WRITE must not deref user pointer");
                }
                SyscallReq::Close { fd } => {
                    kani::assert(u64::from(fd.0) == args[0], "SYS_CLOSE fd must fit u32");
                }
                SyscallReq::Lseek { fd, whence, .. } => {
                    kani::assert(u64::from(fd.0) == args[0], "SYS_LSEEK fd must fit u32");
                    kani::assert(args[2] <= 4, "SYS_LSEEK whence must be bounded");
                    kani::assert(
                        u32::try_from(args[2])
                            .ok()
                            .and_then(|w| Whence::decode(w).ok())
                            == Some(whence),
                        "SYS_LSEEK whence must match Whence::decode",
                    );
                }
                SyscallReq::MmapAnon { .. } => {
                    kani::assert(args[2] <= 0x7, "SYS_MMAP prot bits must be bounded");
                }
                SyscallReq::ClockGetTime { clock } => {
                    kani::assert(
                        u32::try_from(args[0])
                            .ok()
                            .and_then(|c| ClockId::decode(c).ok())
                            == Some(clock),
                        "SYS_CLOCK_GETTIME clock must match ClockId::decode",
                    );
                }
                SyscallReq::OpenAt { path, .. } => {
                    kani::assert(path.is_empty(), "SYS_OPENAT must not deref user pointer");
                }
                SyscallReq::Munmap { .. }
                | SyscallReq::Brk { .. }
                | SyscallReq::SchedYield
                | SyscallReq::GetPid
                | SyscallReq::Uname
                | SyscallReq::Exit { .. } => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utsname_deterministic_default_release_is_aligned() {
        let uts = UtsName::deterministic_default();
        assert_eq!(core::mem::size_of::<UtsName>(), 390);
        assert!(uts.release.starts_with(b"7.4.0-ferrux\0"));
        assert!(uts.domainname.starts_with(b"(none)\0"));
    }

    #[test]
    fn phase1_syscall_numbers_match_x86_64_table() {
        assert_eq!(nr::SYS_FSTAT, 5);
        assert_eq!(nr::SYS_MPROTECT, 10);
        assert_eq!(nr::SYS_IOCTL, 16);
        assert_eq!(nr::SYS_NANOSLEEP, 35);
        assert_eq!(nr::SYS_EXECVE, 59);
        assert_eq!(nr::SYS_WAIT4, 61);
        assert_eq!(nr::SYS_KILL, 62);
        assert_eq!(nr::SYS_FCNTL, 72);
        assert_eq!(nr::SYS_GETCWD, 79);
        assert_eq!(nr::SYS_CHDIR, 80);
        assert_eq!(nr::SYS_GETUID, 102);
        assert_eq!(nr::SYS_ARCH_PRCTL, 158);
        assert_eq!(nr::SYS_EXIT_GROUP, 231);
        assert_eq!(nr::SYS_DUP3, 292);
        assert_eq!(nr::SYS_PIPE2, 293);
        assert_eq!(nr::SYS_GETRANDOM, 318);
    }

    #[test]
    fn open_flags_cloexec_and_p1_decoder_validate_bits() {
        assert_eq!(OpenFlags::O_CLOEXEC, 0o2_000_000);
        let decoded = OpenFlagsP1::decode(
            OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC | OpenFlags::O_CLOEXEC,
        );
        assert_eq!(
            decoded,
            Ok(OpenFlagsP1 {
                readable: true,
                writable: true,
                create: true,
                truncate: true,
                append: false,
                cloexec: true,
            })
        );
        assert_eq!(OpenFlagsP1::decode(0b11), Err(Errno::Einval));
        assert_eq!(OpenFlagsP1::decode(0x8000_0000), Err(Errno::Einval));
        // Phase 0 OpenFlags::decode remains valid for O_CLOEXEC callers.
        assert!(OpenFlags::decode(OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC).is_ok());
    }

    #[test]
    fn mprotect_flags_decode_and_reject_invalid_bits() {
        assert_eq!(
            MprotectFlags::decode(MprotectFlags::PROT_NONE),
            Ok(MprotectFlags {
                read: false,
                write: false,
                exec: false,
            })
        );
        let rwx = MprotectFlags::decode(
            MprotectFlags::PROT_READ | MprotectFlags::PROT_WRITE | MprotectFlags::PROT_EXEC,
        );
        assert_eq!(
            rwx.map(MprotectFlags::into_prot_flags),
            Ok(ProtFlags {
                read: true,
                write: true,
                exec: true,
            })
        );
        assert_eq!(MprotectFlags::decode(0x8), Err(Errno::Einval));
    }

    #[test]
    fn fcntl_cmd_and_arch_prctl_code_decoders_validate() {
        assert_eq!(FcntlCmd::decode(FcntlCmd::F_DUPFD), Ok(FcntlCmd::DupFd));
        assert_eq!(FcntlCmd::decode(FcntlCmd::F_GETFD), Ok(FcntlCmd::GetFd));
        assert_eq!(FcntlCmd::decode(FcntlCmd::F_SETFD), Ok(FcntlCmd::SetFd));
        assert_eq!(FcntlCmd::decode(FcntlCmd::F_GETFL), Ok(FcntlCmd::GetFl));
        assert_eq!(FcntlCmd::decode(FcntlCmd::F_SETFL), Ok(FcntlCmd::SetFl));
        assert_eq!(
            FcntlCmd::decode(FcntlCmd::F_DUPFD_CLOEXEC),
            Ok(FcntlCmd::DupFdCloexec)
        );
        assert_eq!(FcntlCmd::decode(999), Err(Errno::Einval));

        assert_eq!(
            ArchPrctlCode::decode(ArchPrctlCode::ARCH_SET_GS),
            Ok(ArchPrctlCode::SetGs)
        );
        assert_eq!(
            ArchPrctlCode::decode(ArchPrctlCode::ARCH_SET_FS),
            Ok(ArchPrctlCode::SetFs)
        );
        assert_eq!(
            ArchPrctlCode::decode(ArchPrctlCode::ARCH_GET_FS),
            Ok(ArchPrctlCode::GetFs)
        );
        assert_eq!(
            ArchPrctlCode::decode(ArchPrctlCode::ARCH_GET_GS),
            Ok(ArchPrctlCode::GetGs)
        );
        assert_eq!(ArchPrctlCode::decode(0x1005), Err(Errno::Einval));
    }

    #[test]
    fn dup3_pipe2_and_getrandom_flags_validate() {
        assert_eq!(
            Dup3Flags::decode(Dup3Flags::O_CLOEXEC),
            Ok(Dup3Flags { cloexec: true })
        );
        assert_eq!(Dup3Flags::decode(0), Ok(Dup3Flags { cloexec: false }));
        assert_eq!(Dup3Flags::decode(0x1), Err(Errno::Einval));

        assert_eq!(
            Pipe2Flags::decode(Pipe2Flags::O_NONBLOCK | Pipe2Flags::O_CLOEXEC),
            Ok(Pipe2Flags {
                nonblock: true,
                cloexec: true,
            })
        );
        assert_eq!(Pipe2Flags::decode(0x1), Err(Errno::Einval));

        assert_eq!(
            GetRandomFlags::decode(GetRandomFlags::GRND_NONBLOCK | GetRandomFlags::GRND_RANDOM),
            Ok(GetRandomFlags {
                nonblock: true,
                random: true,
                insecure: false,
            })
        );
        assert_eq!(
            GetRandomFlags::decode(GetRandomFlags::GRND_NONBLOCK | GetRandomFlags::GRND_INSECURE),
            Ok(GetRandomFlags {
                nonblock: true,
                random: false,
                insecure: true,
            })
        );
        assert_eq!(
            GetRandomFlags::decode(GetRandomFlags::GRND_RANDOM | GetRandomFlags::GRND_INSECURE),
            Err(Errno::Einval)
        );
        assert_eq!(
            GetRandomFlags::decode(
                GetRandomFlags::GRND_NONBLOCK
                    | GetRandomFlags::GRND_RANDOM
                    | GetRandomFlags::GRND_INSECURE
            ),
            Err(Errno::Einval)
        );
        assert_eq!(GetRandomFlags::decode(0x8), Err(Errno::Einval));
    }

    #[test]
    fn decode_syscall_p1_covers_all_phase1_syscalls() {
        assert_eq!(
            decode_syscall_p1(nr::SYS_FSTAT, [3, 0x1000, 0, 0, 0, 0]),
            Ok(SyscallPhase1Req::Fstat { fd: Fd(3) })
        );
        assert_eq!(
            decode_syscall_p1(
                nr::SYS_MPROTECT,
                [
                    0x2000,
                    4096,
                    u64::from(MprotectFlags::PROT_READ | MprotectFlags::PROT_EXEC),
                    0,
                    0,
                    0,
                ],
            ),
            Ok(SyscallPhase1Req::Mprotect {
                addr: VirtAddr(0x2000),
                len: 4096,
                prot: MprotectFlags {
                    read: true,
                    write: false,
                    exec: true,
                },
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_IOCTL, [0, 0x5401, 0x3000, 0, 0, 0]),
            Ok(SyscallPhase1Req::Ioctl {
                fd: Fd(0),
                request: 0x5401,
                arg: 0x3000,
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_NANOSLEEP, [0x4000, 0, 0, 0, 0, 0]),
            Ok(SyscallPhase1Req::Nanosleep {
                req_ptr: VirtAddr(0x4000),
                rem_ptr: None,
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_EXECVE, [0x5000, 0x5100, 0x5200, 0, 0, 0]),
            Ok(SyscallPhase1Req::Execve {
                path_ptr: VirtAddr(0x5000),
                argv_ptr: VirtAddr(0x5100),
                envp_ptr: VirtAddr(0x5200),
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_WAIT4, [u64::MAX, 0x6000, 1, 0, 0, 0]),
            Ok(SyscallPhase1Req::Wait4 {
                pid: -1,
                status_ptr: Some(VirtAddr(0x6000)),
                options: 1,
                rusage_ptr: None,
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_KILL, [42, 9, 0, 0, 0, 0]),
            Ok(SyscallPhase1Req::Kill { pid: 42, sig: 9 })
        );
        assert_eq!(
            decode_syscall_p1(
                nr::SYS_FCNTL,
                [4, u64::from(FcntlCmd::F_DUPFD_CLOEXEC), 10, 0, 0, 0],
            ),
            Ok(SyscallPhase1Req::Fcntl {
                fd: Fd(4),
                cmd: FcntlCmd::DupFdCloexec,
                arg: 10,
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_GETCWD, [0x7000, 128, 0, 0, 0, 0]),
            Ok(SyscallPhase1Req::Getcwd {
                buf_ptr: VirtAddr(0x7000),
                size: 128,
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_CHDIR, [0x8000, 0, 0, 0, 0, 0]),
            Ok(SyscallPhase1Req::Chdir {
                path_ptr: VirtAddr(0x8000),
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_GETUID, [0; 6]),
            Ok(SyscallPhase1Req::Getuid)
        );
        assert_eq!(
            decode_syscall_p1(
                nr::SYS_ARCH_PRCTL,
                [u64::from(ArchPrctlCode::ARCH_SET_FS), 0x9000, 0, 0, 0, 0],
            ),
            Ok(SyscallPhase1Req::ArchPrctl {
                code: ArchPrctlCode::SetFs,
                addr: 0x9000,
            })
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_EXIT_GROUP, [7, 0, 0, 0, 0, 0]),
            Ok(SyscallPhase1Req::ExitGroup { status: 7 })
        );
        assert_eq!(
            decode_syscall_p1(
                nr::SYS_DUP3,
                [3, 5, u64::from(Dup3Flags::O_CLOEXEC), 0, 0, 0],
            ),
            Ok(SyscallPhase1Req::Dup3 {
                oldfd: Fd(3),
                newfd: Fd(5),
                flags: Dup3Flags { cloexec: true },
            })
        );
        assert_eq!(
            decode_syscall_p1(
                nr::SYS_PIPE2,
                [
                    0xa000,
                    u64::from(Pipe2Flags::O_NONBLOCK | Pipe2Flags::O_CLOEXEC),
                    0,
                    0,
                    0,
                    0,
                ],
            ),
            Ok(SyscallPhase1Req::Pipe2 {
                fds_ptr: VirtAddr(0xa000),
                flags: Pipe2Flags {
                    nonblock: true,
                    cloexec: true,
                },
            })
        );
        assert_eq!(
            decode_syscall_p1(
                nr::SYS_GETRANDOM,
                [
                    0xb000,
                    32,
                    u64::from(GetRandomFlags::GRND_NONBLOCK),
                    0,
                    0,
                    0
                ],
            ),
            Ok(SyscallPhase1Req::Getrandom {
                buf_ptr: VirtAddr(0xb000),
                len: 32,
                flags: GetRandomFlags {
                    nonblock: true,
                    random: false,
                    insecure: false,
                },
            })
        );
    }

    #[test]
    fn decode_syscall_p1_rejects_invalid_args_and_enosys() {
        assert_eq!(
            decode_syscall_p1(nr::SYS_FSTAT, [u64::MAX, 0, 0, 0, 0, 0]),
            Err(Errno::Ebadf)
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_MPROTECT, [0x1000, 4096, 0x10, 0, 0, 0]),
            Err(Errno::Einval)
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_FCNTL, [3, 42, 0, 0, 0, 0]),
            Err(Errno::Einval)
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_ARCH_PRCTL, [0x9999, 0, 0, 0, 0, 0]),
            Err(Errno::Einval)
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_DUP3, [3, 4, 0x1, 0, 0, 0]),
            Err(Errno::Einval)
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_PIPE2, [0x1000, 0x1, 0, 0, 0, 0]),
            Err(Errno::Einval)
        );
        assert_eq!(
            decode_syscall_p1(nr::SYS_GETRANDOM, [0x1000, 16, 0x10, 0, 0, 0]),
            Err(Errno::Einval)
        );
        assert_eq!(decode_syscall_p1(9999, [0; 6]), Err(Errno::Enosys));
        // Phase 0 decoder remains stable and rejects unknown/Phase-1 numbers with Enosys.
        assert_eq!(
            decode_syscall(nr::SYS_GETPID, [0; 6]),
            Ok(SyscallReq::GetPid)
        );
        assert_eq!(
            decode_syscall(nr::SYS_GETRANDOM, [0; 6]),
            Err(Errno::Enosys)
        );
    }

    #[test]
    fn phase2_missing_syscall_numbers_match_x86_64_table() {
        assert_eq!(nr::SYS_RT_SIGACTION, 13);
        assert_eq!(nr::SYS_RT_SIGPROCMASK, 14);
        assert_eq!(nr::SYS_DUP, 32);
        assert_eq!(nr::SYS_DUP2, 33);
        assert_eq!(nr::SYS_CLONE, 56);
        assert_eq!(nr::SYS_FORK, 57);
        assert_eq!(nr::SYS_SETPGID, 109);
        assert_eq!(nr::SYS_GETPPID, 110);
        assert_eq!(nr::SYS_GETPGID, 121);
        assert_eq!(nr::SYS_FUTEX, 202);
    }

    #[test]
    fn ioctl_request_constants_match_linux_x86_64() {
        assert_eq!(ioctl::TCGETS, 0x5401);
        assert_eq!(ioctl::TIOCGWINSZ, 0x5413);
        assert_eq!(ioctl::FIONREAD, 0x541B);
        assert_eq!(
            decode_syscall_p1(nr::SYS_IOCTL, [0, ioctl::TCGETS, 0x3000, 0, 0, 0]),
            Ok(SyscallPhase1Req::Ioctl {
                fd: Fd(0),
                request: ioctl::TCGETS,
                arg: 0x3000,
            })
        );
    }

    #[test]
    fn whence_and_clock_id_decode_all_variants() {
        assert_eq!(Whence::decode(0), Ok(Whence::SeekSet));
        assert_eq!(Whence::decode(1), Ok(Whence::SeekCur));
        assert_eq!(Whence::decode(2), Ok(Whence::SeekEnd));
        assert_eq!(Whence::decode(3), Ok(Whence::SeekData));
        assert_eq!(Whence::decode(4), Ok(Whence::SeekHole));
        assert_eq!(Whence::decode(5), Err(Errno::Einval));

        assert_eq!(ClockId::decode(0), Ok(ClockId::Realtime));
        assert_eq!(ClockId::decode(1), Ok(ClockId::Monotonic));
        assert_eq!(ClockId::decode(2), Err(Errno::Einval));
        assert_eq!(ClockId::decode(3), Err(Errno::Einval));
        assert_eq!(ClockId::decode(4), Ok(ClockId::MonotonicRaw));
        assert_eq!(ClockId::decode(5), Ok(ClockId::RealtimeCoarse));
        assert_eq!(ClockId::decode(6), Ok(ClockId::MonotonicCoarse));
        assert_eq!(ClockId::decode(7), Ok(ClockId::Boottime));
        assert_eq!(ClockId::decode(8), Err(Errno::Einval));

        assert_eq!(
            decode_syscall(nr::SYS_LSEEK, [3, 64, 3, 0, 0, 0]),
            Ok(SyscallReq::Lseek {
                fd: Fd(3),
                offset: 64,
                whence: Whence::SeekData,
            })
        );
        assert_eq!(
            decode_syscall(nr::SYS_LSEEK, [3, 64, 4, 0, 0, 0]),
            Ok(SyscallReq::Lseek {
                fd: Fd(3),
                offset: 64,
                whence: Whence::SeekHole,
            })
        );
        assert_eq!(
            decode_syscall(nr::SYS_CLOCK_GETTIME, [4, 0, 0, 0, 0, 0]),
            Ok(SyscallReq::ClockGetTime {
                clock: ClockId::MonotonicRaw,
            })
        );
        assert_eq!(
            decode_syscall(nr::SYS_CLOCK_GETTIME, [7, 0, 0, 0, 0, 0]),
            Ok(SyscallReq::ClockGetTime {
                clock: ClockId::Boottime,
            })
        );
    }

    #[test]
    fn hardware_effect_set_fs_and_gs_base_batch() {
        let mut batch = EffectBatch::new();
        assert_eq!(
            batch.push(HardwareEffect::SetFsBase { addr: 0x1000 }),
            Ok(())
        );
        assert_eq!(
            batch.push(HardwareEffect::SetGsBase { addr: 0x2000 }),
            Ok(())
        );
        assert_eq!(batch.len(), 2);
        let mut iter = batch.iter();
        assert_eq!(
            iter.next(),
            Some(&HardwareEffect::SetFsBase { addr: 0x1000 })
        );
        assert_eq!(
            iter.next(),
            Some(&HardwareEffect::SetGsBase { addr: 0x2000 })
        );
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn effect_batch_capacity_is_sixteen() {
        let mut batch = EffectBatch::new();
        for i in 0..EFFECT_BATCH_CAPACITY {
            let pid = Pid(u32::try_from(i).unwrap_or(0));
            assert_eq!(
                batch.push(HardwareEffect::SwitchAddressSpace { next_pid: pid }),
                Ok(())
            );
        }
        assert_eq!(batch.len(), 16);
        assert_eq!(
            batch.push(HardwareEffect::HaltIfNoRunnableTasks),
            Err(Errno::Enospc)
        );
    }
}
