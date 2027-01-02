#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;

/// Standard 4 KiB architectural page size.
pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = 4095;

/// Linux UAPI error numbers matching `include/uapi/asm-generic/errno-base.h`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Errno {
    Eperm = 1,
    Enoent = 2,
    Esrch = 3,
    Eintr = 4,
    Eio = 5,
    Enxio = 6,
    E2big = 7,
    Enoexec = 8,
    Ebadf = 9,
    Echild = 10,
    Eagain = 11,
    Enomem = 12,
    Eacces = 13,
    Efault = 14,
    Ebusy = 16,
    Eexist = 17,
    Enodev = 19,
    Enotdir = 20,
    Eisdir = 21,
    Einval = 22,
    Enfile = 23,
    Emfile = 24,
    Enotty = 25,
    Enospc = 28,
    Espipe = 29,
    Erofs = 30,
    Epipe = 32,
    Erange = 34,
    Enosys = 38,
    Eoverflow = 75,
}

impl Errno {
    /// Encodes the `Errno` into a negative Linux ABI syscall return value (`-errno`).
    #[must_use]
    pub const fn to_kernel_ret(self) -> isize {
        match self {
            Self::Eperm => -1,
            Self::Enoent => -2,
            Self::Esrch => -3,
            Self::Eintr => -4,
            Self::Eio => -5,
            Self::Enxio => -6,
            Self::E2big => -7,
            Self::Enoexec => -8,
            Self::Ebadf => -9,
            Self::Echild => -10,
            Self::Eagain => -11,
            Self::Enomem => -12,
            Self::Eacces => -13,
            Self::Efault => -14,
            Self::Ebusy => -16,
            Self::Eexist => -17,
            Self::Enodev => -19,
            Self::Enotdir => -20,
            Self::Eisdir => -21,
            Self::Einval => -22,
            Self::Enfile => -23,
            Self::Emfile => -24,
            Self::Enotty => -25,
            Self::Enospc => -28,
            Self::Espipe => -29,
            Self::Erofs => -30,
            Self::Epipe => -32,
            Self::Erange => -34,
            Self::Enosys => -38,
            Self::Eoverflow => -75,
        }
    }
}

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
    #[must_use]
    pub const fn is_page_aligned(self) -> bool {
        (self.0 & PAGE_MASK) == 0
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

/// Type-safe generational capability handle into a bounded `Arena<T, N>`.
/// Uses `PhantomData<fn() -> T>` so `GenId<T>` is unconditionally `Copy + Eq + Ord + Send + Sync`.
pub struct GenId<T> {
    index: u32,
    generation: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> fmt::Debug for GenId<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenId")
            .field("index", &self.index)
            .field("generation", &self.generation)
            .finish()
    }
}

impl<T> Copy for GenId<T> {}

impl<T> Clone for GenId<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for GenId<T> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.generation == other.generation
    }
}

impl<T> Eq for GenId<T> {}

impl<T> PartialOrd for GenId<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for GenId<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.index.cmp(&other.index) {
            Ordering::Equal => self.generation.cmp(&other.generation),
            ord => ord,
        }
    }
}

impl<T> Hash for GenId<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.index.hash(state);
        self.generation.hash(state);
    }
}

impl<T> GenId<T> {
    #[must_use]
    pub const fn index(self) -> u32 {
        self.index
    }

    #[must_use]
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

#[derive(Debug)]
struct Slot<T> {
    generation: u32,
    value: Option<T>,
}

/// Deterministic, fixed-capacity generational arena replacing C pointers and `list_head`.
/// Allocations scan canonically from lowest free slot index, ensuring reproducible IDs.
#[derive(Debug)]
pub struct Arena<T, const N: usize> {
    slots: [Slot<T>; N],
    len: usize,
}

impl<T, const N: usize> Default for Arena<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Arena<T, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const {
                Slot {
                    generation: 1,
                    value: None,
                }
            }; N],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Inserts `value` into the lowest-index vacant slot, returning its generational handle.
    pub fn insert(&mut self, value: T) -> Result<GenId<T>, Errno> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.value.is_none() {
                let index_u32 = u32::try_from(idx).map_err(|_| Errno::Enomem)?;
                slot.value = Some(value);
                self.len = self.len.saturating_add(1);
                return Ok(GenId {
                    index: index_u32,
                    generation: slot.generation,
                    _marker: PhantomData,
                });
            }
        }
        Err(Errno::Enomem)
    }

    #[must_use]
    pub fn get(&self, id: GenId<T>) -> Option<&T> {
        let idx = usize::try_from(id.index).ok()?;
        let slot = self.slots.get(idx)?;
        if slot.generation == id.generation {
            slot.value.as_ref()
        } else {
            None
        }
    }

    #[must_use]
    pub fn get_mut(&mut self, id: GenId<T>) -> Option<&mut T> {
        let idx = usize::try_from(id.index).ok()?;
        let slot = self.slots.get_mut(idx)?;
        if slot.generation == id.generation {
            slot.value.as_mut()
        } else {
            None
        }
    }

    /// Removes the item associated with `id` and bumps the slot generation so stale handles fail.
    pub fn remove(&mut self, id: GenId<T>) -> Option<T> {
        let idx = usize::try_from(id.index).ok()?;
        let slot = self.slots.get_mut(idx)?;
        if slot.generation == id.generation && slot.value.is_some() {
            slot.generation = slot.generation.wrapping_add(1).max(1);
            self.len = self.len.saturating_sub(1);
            slot.value.take()
        } else {
            None
        }
    }

    /// Deterministic canonical iteration ordered strictly by slot index.
    pub fn iter(&self) -> impl Iterator<Item = (GenId<T>, &T)> {
        self.slots.iter().enumerate().filter_map(|(idx, slot)| {
            let index_u32 = u32::try_from(idx).ok()?;
            let val = slot.value.as_ref()?;
            Some((
                GenId {
                    index: index_u32,
                    generation: slot.generation,
                    _marker: PhantomData,
                },
                val,
            ))
        })
    }

    /// Deterministic mutable iteration ordered strictly by slot index.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (GenId<T>, &mut T)> {
        self.slots.iter_mut().enumerate().filter_map(|(idx, slot)| {
            let index_u32 = u32::try_from(idx).ok()?;
            let generation = slot.generation;
            let val = slot.value.as_mut()?;
            Some((
                GenId {
                    index: index_u32,
                    generation,
                    _marker: PhantomData,
                },
                val,
            ))
        })
    }
}

/// Deterministic FNV-1a 64-bit state hasher (zero random seed, reproducible across platforms).
#[derive(Debug, Clone)]
pub struct DeterministicHasher {
    state: u64,
}

impl Default for DeterministicHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicHasher {
    pub const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    pub const PRIME: u64 = 0x0100_0000_01b3;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Self::OFFSET_BASIS,
        }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state ^= u64::from(b);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
    }

    pub fn write_u64(&mut self, val: u64) {
        self.write_bytes(&val.to_le_bytes());
    }

    pub fn write_u32(&mut self, val: u32) {
        self.write_bytes(&val.to_le_bytes());
    }

    #[must_use]
    pub const fn finish(&self) -> u64 {
        self.state
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_arena_slot_conservation_and_capacity() {
        let mut arena: Arena<u64, 4> = Arena::new();
        kani::assert(arena.is_empty(), "new arena must be empty");
        kani::assert(arena.len() == 0, "new arena len must be 0");

        let mut handles: [Option<GenId<u64>>; 4] = [None; 4];

        let mut step = 0usize;
        while step < 4 {
            let op_insert: bool = kani::any();
            if op_insert {
                let val: u64 = kani::any();
                let before = arena.len();
                match arena.insert(val) {
                    Ok(id) => {
                        kani::assert(before < arena.capacity(), "insert succeeded past capacity");
                        kani::assert(arena.len() == before + 1, "insert must increment len by 1");
                        kani::assert(
                            arena.get(id) == Some(&val),
                            "inserted value must be retrievable",
                        );
                        handles[step] = Some(id);
                    }
                    Err(err) => {
                        kani::assert(err == Errno::Enomem, "full arena insert must return Enomem");
                        kani::assert(before == arena.capacity(), "Enomem only when arena is full");
                        kani::assert(arena.len() == before, "failed insert must preserve len");
                    }
                }
            } else {
                let pick: usize = kani::any();
                kani::assume(pick < 4);
                if let Some(h) = handles[pick] {
                    let before = arena.len();
                    let removed = arena.remove(h);
                    if removed.is_some() {
                        kani::assert(arena.len() == before - 1, "remove must decrement len by 1");
                        kani::assert(arena.get(h).is_none(), "removed handle must be invalid");
                        handles[pick] = None;
                    } else {
                        kani::assert(arena.len() == before, "failed remove must preserve len");
                    }
                }
            }

            kani::assert(
                arena.len() <= arena.capacity(),
                "len must never exceed capacity",
            );
            kani::assert(
                arena.is_empty() == (arena.len() == 0),
                "is_empty must match len == 0",
            );
            kani::assert(
                arena.iter().count() == arena.len(),
                "iter count must match len",
            );
            step += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_arena_aba_rejection() {
        let mut arena: Arena<u64, 4> = Arena::new();
        let v1: u64 = kani::any();
        let v2: u64 = kani::any();

        let h1 = match arena.insert(v1) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "first insert into empty arena must succeed");
                return;
            }
        };
        kani::assert(arena.get(h1) == Some(&v1), "live handle must resolve to v1");
        kani::assert(
            arena.remove(h1) == Some(v1),
            "removing live handle must return v1",
        );
        kani::assert(arena.get(h1).is_none(), "stale handle get must return None");
        kani::assert(
            arena.get_mut(h1).is_none(),
            "stale handle get_mut must return None",
        );
        kani::assert(arena.remove(h1).is_none(), "double remove must return None");

        let h2 = match arena.insert(v2) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "re-insert after remove must succeed");
                return;
            }
        };
        kani::assert(
            h1.index() == h2.index(),
            "lowest vacant slot must be reused",
        );
        kani::assert(
            h1.generation() != h2.generation(),
            "reused slot generation must differ",
        );
        kani::assert(h2.generation() >= 1, "generation must remain non-zero");
        kani::assert(
            arena.get(h1).is_none(),
            "stale ABA handle get must be rejected",
        );
        kani::assert(
            arena.get_mut(h1).is_none(),
            "stale ABA handle get_mut must be rejected",
        );
        kani::assert(
            arena.remove(h1).is_none(),
            "stale ABA handle remove must be rejected",
        );
        kani::assert(arena.get(h2) == Some(&v2), "new handle must resolve to v2");
        kani::assert(arena.len() == 1, "slot conservation after ABA reuse");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_arena_generation_wrap_never_zero() {
        let mut arena: Arena<u64, 4> = Arena::new();
        arena.slots[0].generation = u32::MAX;

        let v1: u64 = kani::any();
        let v2: u64 = kani::any();
        let h1 = match arena.insert(v1) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "insert into slot 0 must succeed");
                return;
            }
        };
        kani::assert(
            h1.generation() == u32::MAX,
            "initial handle captures u32::MAX generation",
        );
        kani::assert(arena.remove(h1) == Some(v1), "remove must return v1");
        kani::assert(
            arena.slots[0].generation == 1,
            "wrapped generation must skip 0 to 1",
        );

        let h2 = match arena.insert(v2) {
            Ok(id) => id,
            Err(_) => {
                kani::assert(false, "re-insert after wrap must succeed");
                return;
            }
        };
        kani::assert(h2.generation() == 1, "new handle uses wrapped generation 1");
        kani::assert(arena.get(h1).is_none(), "pre-wrap handle must be rejected");
        kani::assert(
            arena.get(h2) == Some(&v2),
            "post-wrap handle must resolve to v2",
        );
    }

    #[kani::proof]
    fn proof_arena_arbitrary_handle_bounds_and_panic_free() {
        let mut arena: Arena<u64, 4> = Arena::new();
        let raw_idx: u32 = kani::any();
        let raw_gen: u32 = kani::any();
        let forged: GenId<u64> = GenId {
            index: raw_idx,
            generation: raw_gen,
            _marker: PhantomData,
        };

        let got = arena.get(forged).is_some();
        let got_mut = arena.get_mut(forged).is_some();
        let removed = arena.remove(forged).is_some();

        kani::assert(
            !got && !got_mut && !removed,
            "empty arena must reject all handles",
        );
        kani::assert(arena.is_empty(), "empty arena must remain empty");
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
            assert_eq!(arena.get(h1), Some(&42));
            assert_eq!(arena.remove(h1), Some(42));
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
