// SPDX-License-Identifier: GPL-2.0-only
//! Layer 0 canonical value types, Linux UAPI error numbers, ABA-safe generational
//! arenas, deterministic hashing, and invariant verification contracts.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

pub mod arena;
pub mod errno;
pub mod hash;

pub use arena::{Arena, GenId};
pub use errno::Errno;
pub use hash::{DeterministicHasher, HashState, InvariantError, VerifyInvariants};

/// Standard 4 KiB architectural page size.
pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = 4095;

/// Canonical Process / Task Identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u32);

/// Per-process File Descriptor index.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(pub u32);

/// POSIX User Identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid(pub u32);

/// POSIX Group Identifier.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gid(pub u32);

/// Physical address newtype shared across HAL, MM, DMA, and IOMMU layers.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PhysAddr(pub u64);

impl PhysAddr {
    #[must_use]
    pub const fn is_page_aligned(self) -> bool {
        (self.0 & PAGE_MASK) == 0
    }

    #[must_use]
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[must_use]
    pub const fn align_up_page(self) -> Option<Self> {
        match self.0.checked_add(PAGE_MASK) {
            Some(v) => Some(Self(v & !PAGE_MASK)),
            None => None,
        }
    }
}

/// Bus-visible DMA I/O virtual address newtype.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DmaAddr(pub u64);

/// Linux 64-bit device number (`huge_encode_dev` / `huge_decode_dev` in `include/linux/kdev_t.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DevId(pub u64);

impl DevId {
    /// Encodes `(major, minor)` using Linux's 64-bit `huge_encode_dev` bit layout.
    #[must_use]
    pub const fn makedev(major: u32, minor: u32) -> Self {
        let maj = major as u64;
        let min = minor as u64;
        let encoded =
            (min & 0xff) | ((maj & 0xfff) << 8) | ((min & !0xff) << 12) | ((maj & !0xfff) << 32);
        Self(encoded)
    }

    #[must_use]
    pub const fn major(self) -> u32 {
        (((self.0 >> 8) & 0xfff) | ((self.0 >> 32) & !0xfff)) as u32
    }

    #[must_use]
    pub const fn minor(self) -> u32 {
        ((self.0 & 0xff) | ((self.0 >> 12) & !0xff)) as u32
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Linux UAPI page protection flags (`include/uapi/asm-generic/mman-common.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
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

    /// Constructs `ProtFlags` from a raw Linux `PROT_*` bitmask, rejecting unknown bits.
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !0x7) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            read: (raw & Self::PROT_READ) != 0,
            write: (raw & Self::PROT_WRITE) != 0,
            exec: (raw & Self::PROT_EXEC) != 0,
        })
    }

    /// Returns `true` if both write and execute permissions are set (W^X violation).
    #[must_use]
    pub const fn is_wx(self) -> bool {
        self.write && self.exec
    }
}

/// Validated canonical user/kernel virtual address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtAddr(pub u64);

impl VirtAddr {
    /// Highest canonical x86_64 4-level user-space page boundary (`TASK_SIZE_MAX - PAGE_SIZE`).
    pub const USER_CANONICAL_MAX: u64 = 0x0000_7FFF_FFFF_F000;
    /// Lowest canonical x86_64 4-level higher-half kernel address.
    pub const KERNEL_CANONICAL_MIN: u64 = 0xFFFF_8000_0000_0000;

    #[must_use]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn is_page_aligned(self) -> bool {
        (self.0 & PAGE_MASK) == 0
    }

    /// Returns `true` if `self` lies in the 4-level canonical x86_64 address space.
    #[must_use]
    pub const fn is_canonical_x86_64(self) -> bool {
        let top = self.0 >> 47;
        top == 0 || top == 0x1_FFFF
    }

    /// Returns `true` if `self` is a non-null canonical user-space address below `task_size`.
    #[must_use]
    pub const fn is_user_canonical(self, task_size: u64) -> bool {
        self.0 != 0 && self.0 < task_size && self.0 <= Self::USER_CANONICAL_MAX
    }

    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Aligns the address upward to the next `PAGE_SIZE` boundary using checked arithmetic.
    pub const fn align_up_page(self) -> Option<Self> {
        let mask = PAGE_MASK;
        match self.0.checked_add(mask) {
            Some(v) => Some(Self(v & !mask)),
            None => None,
        }
    }
}

/// Monotonic deterministic kernel logical timestamp in nanoseconds.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LogicalTick(pub u64);

/// Linux ABI `struct timespec` representation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct Timespec {
    pub tv_sec: u64,
    pub tv_nsec: u64,
}

impl Timespec {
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

/// Canonical Linux `POLL*` readiness bitmask (`include/uapi/asm-generic/poll.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct PollFlags(u32);

impl PollFlags {
    pub const POLLIN: Self = Self(0x0001);
    pub const POLLPRI: Self = Self(0x0002);
    pub const POLLOUT: Self = Self(0x0004);
    pub const POLLERR: Self = Self(0x0008);
    pub const POLLHUP: Self = Self(0x0010);
    pub const POLLNVAL: Self = Self(0x0020);
    pub const POLLRDNORM: Self = Self(0x0040);
    pub const POLLWRNORM: Self = Self(0x0100);
    pub const POLLRDHUP: Self = Self(0x2000);

    pub const KNOWN_MASK: u32 = Self::POLLIN.0
        | Self::POLLPRI.0
        | Self::POLLOUT.0
        | Self::POLLERR.0
        | Self::POLLHUP.0
        | Self::POLLNVAL.0
        | Self::POLLRDNORM.0
        | Self::POLLWRNORM.0
        | Self::POLLRDHUP.0;

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::KNOWN_MASK)
    }

    pub const fn from_bits_checked(bits: u32) -> Result<Self, Errno> {
        if (bits & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(bits))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for PollFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for PollFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for PollFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for PollFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Canonical Linux `clockid_t` identifiers (`include/uapi/linux/time.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ClockId {
    Realtime = 0,
    Monotonic = 1,
    ProcessCputimeId = 2,
    ThreadCputimeId = 3,
    MonotonicRaw = 4,
    RealtimeCoarse = 5,
    MonotonicCoarse = 6,
    Boottime = 7,
    RealtimeAlarm = 8,
    BoottimeAlarm = 9,
    Tai = 11,
}

impl ClockId {
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        match raw {
            0 => Ok(Self::Realtime),
            1 => Ok(Self::Monotonic),
            2 => Ok(Self::ProcessCputimeId),
            3 => Ok(Self::ThreadCputimeId),
            4 => Ok(Self::MonotonicRaw),
            5 => Ok(Self::RealtimeCoarse),
            6 => Ok(Self::MonotonicCoarse),
            7 => Ok(Self::Boottime),
            8 => Ok(Self::RealtimeAlarm),
            9 => Ok(Self::BoottimeAlarm),
            11 => Ok(Self::Tai),
            _ => Err(Errno::Einval),
        }
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self as u32
    }
}

/// Canonical Linux 7.4.0 capability bitset (`CAP_LAST_CAP = 40`, `include/uapi/linux/capability.h`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct CapSet(u64);

impl CapSet {
    /// Highest valid Linux 7.4.0 capability (`CAP_CHECKPOINT_RESTORE = 40`).
    pub const CAP_LAST_CAP: u32 = 40;
    /// Bitmask of all valid Linux 7.4.0 capabilities (`bits 0..=40`).
    pub const VALID_MASK: u64 = (1u64 << 41).wrapping_sub(1);

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn full() -> Self {
        Self(Self::VALID_MASK)
    }

    pub const fn from_raw_checked(raw: u64) -> Result<Self, Errno> {
        if (raw & !Self::VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn has(self, cap: u32) -> bool {
        if cap > Self::CAP_LAST_CAP {
            return false;
        }
        (self.0 & (1u64 << cap)) != 0
    }

    pub const fn set(&mut self, cap: u32) -> Result<(), Errno> {
        if cap > Self::CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        self.0 |= 1u64 << cap;
        Ok(())
    }

    pub const fn clear(&mut self, cap: u32) -> Result<(), Errno> {
        if cap > Self::CAP_LAST_CAP {
            return Err(Errno::Einval);
        }
        self.0 &= !(1u64 << cap);
        Ok(())
    }

    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generational_arena_rejects_stale_handles() {
        let mut arena: Arena<u64, 4> = Arena::new();
        let id1 = arena.insert(42).ok();
        assert!(id1.is_some());
        if let Some(h1) = id1 {
            assert!(arena.contains(h1));
            assert_eq!(arena.get(h1), Some(&42));
            assert_eq!(arena.remove(h1), Some(42));
            assert!(!arena.contains(h1));
            assert_eq!(arena.get(h1), None);

            let id2 = arena.insert(99).ok();
            assert!(id2.is_some());
            if let Some(h2) = id2 {
                assert_eq!(h1.index(), h2.index());
                assert_ne!(h1.generation(), h2.generation());
                assert_eq!(arena.get(h1), None);
                assert_eq!(arena.get(h2), Some(&99));
            }
        }
    }

    #[test]
    fn arena_clear_retain_and_clone_preserve_invariants() {
        let mut arena: Arena<u64, 4> = Arena::new();
        let a = arena.insert(10).ok();
        let b = arena.insert(20).ok();
        let c = arena.insert(30).ok();
        assert!(a.is_some() && b.is_some() && c.is_some());
        let cloned = arena.clone();
        assert_eq!(arena, cloned);
        arena.retain(|_, v| *v != 20);
        assert_eq!(arena.len(), 2);
        if let Some(hb) = b {
            assert_eq!(arena.get(hb), None);
        }
        arena.clear();
        assert!(arena.is_empty());
        assert_eq!(cloned.len(), 3);
    }

    #[test]
    fn dev_id_roundtrips_large_major_minor() {
        let d = DevId::makedev(259, 0x1_2345);
        assert_eq!(d.major(), 259);
        assert_eq!(d.minor(), 0x1_2345);
        let tty = DevId::makedev(5, 1);
        assert_eq!(tty.raw(), 0x0501);
    }

    #[test]
    fn capset_rejects_bits_above_cap_last_cap() {
        assert_eq!(CapSet::full().bits(), (1u64 << 41) - 1);
        assert!(CapSet::from_raw_checked(1u64 << 40).is_ok());
        assert_eq!(CapSet::from_raw_checked(1u64 << 41), Err(Errno::Einval));
        let mut c = CapSet::empty();
        assert_eq!(c.set(40), Ok(()));
        assert!(c.has(40));
        assert_eq!(c.set(41), Err(Errno::Einval));
    }

    #[test]
    fn poll_flags_clock_id_and_errno_extensions() {
        assert_eq!(Errno::Etimedout.to_kernel_ret(), -110);
        assert_eq!(Errno::Emsgsize.to_kernel_ret(), -90);
        assert_eq!(Errno::Edquot.to_kernel_ret(), -122);
        assert_eq!(ClockId::from_raw(11), Ok(ClockId::Tai));
        assert_eq!(ClockId::from_raw(10), Err(Errno::Einval));
        let pf = PollFlags::POLLIN | PollFlags::POLLOUT;
        assert!(pf.contains(PollFlags::POLLIN));
        assert!(!pf.contains(PollFlags::POLLERR));
        assert_eq!(
            PollFlags::from_bits_checked(0x8000_0000),
            Err(Errno::Einval)
        );
    }

    #[test]
    fn virt_addr_canonical_helpers() {
        assert!(VirtAddr(0x1000).is_user_canonical(VirtAddr::USER_CANONICAL_MAX));
        assert!(!VirtAddr(0).is_user_canonical(VirtAddr::USER_CANONICAL_MAX));
        assert!(!VirtAddr(0xFFFF_8000_0000_0000).is_user_canonical(VirtAddr::USER_CANONICAL_MAX));
        assert!(VirtAddr(0xFFFF_8000_0000_0000).is_canonical_x86_64());
        assert!(!VirtAddr(0x0000_8000_0000_0000).is_canonical_x86_64());
    }

    #[test]
    fn prot_flags_from_raw_decodes_known_bits_and_rejects_unknown() {
        assert_eq!(
            ProtFlags::from_raw(ProtFlags::PROT_NONE),
            Ok(ProtFlags {
                read: false,
                write: false,
                exec: false,
            })
        );
        assert_eq!(
            ProtFlags::from_raw(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE),
            Ok(ProtFlags {
                read: true,
                write: true,
                exec: false,
            })
        );
        assert_eq!(
            ProtFlags::from_raw(ProtFlags::PROT_READ | ProtFlags::PROT_EXEC),
            Ok(ProtFlags {
                read: true,
                write: false,
                exec: true,
            })
        );
        assert_eq!(ProtFlags::from_raw(0x8), Err(Errno::Einval));
        assert_eq!(ProtFlags::from_raw(u32::MAX), Err(Errno::Einval));
    }

    #[test]
    fn prot_flags_is_wx_detects_write_plus_exec() {
        let rx = ProtFlags {
            read: true,
            write: false,
            exec: true,
        };
        let rw = ProtFlags {
            read: true,
            write: true,
            exec: false,
        };
        let wx = ProtFlags {
            read: false,
            write: true,
            exec: true,
        };
        let rwx = ProtFlags {
            read: true,
            write: true,
            exec: true,
        };
        assert!(!rx.is_wx());
        assert!(!rw.is_wx());
        assert!(wx.is_wx());
        assert!(rwx.is_wx());
    }

    #[test]
    fn uid_and_gid_preserve_raw_values_and_ordering() {
        assert_eq!(Uid(0).0, 0);
        assert_eq!(Gid(0).0, 0);
        assert!(Uid(0) < Uid(1000));
        assert!(Gid(0) < Gid(1000));
        assert_eq!(Uid(1000), Uid(1000));
        assert_eq!(Gid(1000), Gid(1000));
    }
}
