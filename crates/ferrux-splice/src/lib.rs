//! Deterministic, fixed-capacity zero-copy pipe buffer pool for `splice(2)`,
//! `tee(2)`, and `vmsplice(2)`.
//!
//! All storage lives inside caller-sized fixed arrays with zero heap allocation
//! and zero `unsafe` code. Every pooled page carries an explicit reference count
//! and generation number so that:
//! - `splice` moves buffer references between pipes (or splits a reference in
//!   place for partial transfers) without copying page payloads.
//! - `tee` duplicates buffer references non-destructively between pipes by
//!   incrementing page reference counts.
//! - `vmsplice` imports bounded user slices into pooled pages chunked by
//!   `PAGE_BYTES`.
//! - Closing or draining a pipe explicitly releases every held reference and
//!   zeroes/reclaims pages as soon as their refcount reaches zero.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Default pooled page size (4 KiB).
pub const DEFAULT_PAGE_BYTES: usize = 4096;
/// Default number of pooled pages in [`SpliceSubsystem`].
pub const DEFAULT_POOL_PAGES: usize = 32;
/// Default number of buffer reference slots per pipe ring.
pub const DEFAULT_PIPE_RING_CAP: usize = 16;
/// Default maximum number of concurrent pipes in [`SpliceSubsystem`].
pub const DEFAULT_MAX_PIPES: usize = 16;

/// Linux `SPLICE_F_MOVE` flag (`include/uapi/linux/fcntl.h`).
pub const SPLICE_F_MOVE: u32 = 0x0000_0001;
/// Linux `SPLICE_F_NONBLOCK` flag.
pub const SPLICE_F_NONBLOCK: u32 = 0x0000_0002;
/// Linux `SPLICE_F_MORE` flag.
pub const SPLICE_F_MORE: u32 = 0x0000_0004;
/// Linux `SPLICE_F_GIFT` flag.
pub const SPLICE_F_GIFT: u32 = 0x0000_0008;
const SPLICE_VALID_FLAGS: u32 = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;

/// Validated `SPLICE_F_*` flags bitmask.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct SpliceFlags(u32);

impl SpliceFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);

    /// Decodes raw `SPLICE_F_*` flags, rejecting unknown bits with [`Errno::Einval`].
    pub const fn from_raw(raw: u32) -> Result<Self, Errno> {
        if (raw & !SPLICE_VALID_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_move(self) -> bool {
        (self.0 & SPLICE_F_MOVE) != 0
    }

    #[must_use]
    pub const fn is_nonblock(self) -> bool {
        (self.0 & SPLICE_F_NONBLOCK) != 0
    }

    #[must_use]
    pub const fn is_more(self) -> bool {
        (self.0 & SPLICE_F_MORE) != 0
    }

    #[must_use]
    pub const fn is_gift(self) -> bool {
        (self.0 & SPLICE_F_GIFT) != 0
    }
}

/// Identifies a fixed page slot within a [`PagePool`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageId(pub usize);

/// Identifies a pipe slot within a [`SpliceSubsystem`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PipeId(pub usize);

/// A reference-counted view into a pooled page slot.
///
/// The pool validates `page_id`, `generation`, `offset`, and `len` on every
/// read, clone, or release operation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct BufferRef {
    pub page_id: PageId,
    pub offset: usize,
    pub len: usize,
    pub generation: u32,
    pub gift: bool,
}

impl BufferRef {
    /// Returns the exclusive end offset within the page, checking overflow.
    pub fn end(&self) -> Result<usize, Errno> {
        self.offset.checked_add(self.len).ok_or(Errno::Eoverflow)
    }

    /// Returns a sub-view of this reference starting at `rel_offset` for `sub_len` bytes.
    ///
    /// Does not modify the pool reference count.
    pub fn subview(&self, rel_offset: usize, sub_len: usize) -> Result<Self, Errno> {
        let rel_end = rel_offset.checked_add(sub_len).ok_or(Errno::Eoverflow)?;
        if rel_end > self.len {
            return Err(Errno::Einval);
        }
        let new_offset = self
            .offset
            .checked_add(rel_offset)
            .ok_or(Errno::Eoverflow)?;
        Ok(Self {
            page_id: self.page_id,
            offset: new_offset,
            len: sub_len,
            generation: self.generation,
            gift: self.gift,
        })
    }
}

/// Single fixed-size page slot inside [`PagePool`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct PageSlot<const PAGE_BYTES: usize> {
    data: [u8; PAGE_BYTES],
    refcount: u32,
    generation: u32,
    in_use: bool,
}

impl<const PAGE_BYTES: usize> PageSlot<PAGE_BYTES> {
    const fn empty() -> Self {
        Self {
            data: [0u8; PAGE_BYTES],
            refcount: 0,
            generation: 1,
            in_use: false,
        }
    }
}

/// Fixed-capacity, zero-heap, refcounted page pool backing pipe rings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagePool<const POOL_PAGES: usize, const PAGE_BYTES: usize> {
    slots: [PageSlot<PAGE_BYTES>; POOL_PAGES],
    allocated_pages: usize,
    total_refs: usize,
    next_hint: usize,
}

impl<const POOL_PAGES: usize, const PAGE_BYTES: usize> Default
    for PagePool<POOL_PAGES, PAGE_BYTES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const POOL_PAGES: usize, const PAGE_BYTES: usize> PagePool<POOL_PAGES, PAGE_BYTES> {
    /// Creates an empty page pool with all slots free.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [PageSlot::empty(); POOL_PAGES],
            allocated_pages: 0,
            total_refs: 0,
            next_hint: 0,
        }
    }

    /// Number of pages currently allocated (`refcount >= 1`).
    #[must_use]
    pub const fn allocated_pages(&self) -> usize {
        self.allocated_pages
    }

    /// Number of free pages available for allocation.
    #[must_use]
    pub const fn free_pages(&self) -> usize {
        POOL_PAGES.saturating_sub(self.allocated_pages)
    }

    /// Total number of live [`BufferRef`]s across all allocated pages.
    #[must_use]
    pub const fn total_refs(&self) -> usize {
        self.total_refs
    }

    /// Returns `true` when zero pages are allocated and zero refs are live.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.allocated_pages == 0 && self.total_refs == 0
    }

    /// Returns the current reference count of `page_id`.
    pub fn refcount(&self, page_id: PageId) -> Result<u32, Errno> {
        let slot = self.slots.get(page_id.0).ok_or(Errno::Einval)?;
        Ok(slot.refcount)
    }

    /// Allocates a fresh zeroed page with `refcount == 1`.
    ///
    /// Returns [`Errno::Enomem`] when every slot in the pool is in use.
    pub fn alloc_page(&mut self) -> Result<(PageId, u32), Errno> {
        if POOL_PAGES == 0 || self.allocated_pages >= POOL_PAGES {
            return Err(Errno::Enomem);
        }

        let start = self.next_hint;
        for step in 0..POOL_PAGES {
            let sum = start.checked_add(step).ok_or(Errno::Eoverflow)?;
            let idx = sum.checked_rem(POOL_PAGES).ok_or(Errno::Einval)?;
            let slot = self.slots.get_mut(idx).ok_or(Errno::Einval)?;
            if !slot.in_use {
                slot.in_use = true;
                slot.refcount = 1;
                let generation = slot.generation;
                self.allocated_pages = self
                    .allocated_pages
                    .checked_add(1)
                    .ok_or(Errno::Eoverflow)?;
                self.total_refs = self.total_refs.checked_add(1).ok_or(Errno::Eoverflow)?;
                let next_raw = idx.checked_add(1).ok_or(Errno::Eoverflow)?;
                self.next_hint = next_raw.checked_rem(POOL_PAGES).unwrap_or(0);
                return Ok((PageId(idx), generation));
            }
        }

        Err(Errno::Enomem)
    }

    /// Allocates a page and copies `src` (at most `PAGE_BYTES`) into it.
    pub fn alloc_and_copy(&mut self, src: &[u8], gift: bool) -> Result<BufferRef, Errno> {
        if src.len() > PAGE_BYTES {
            return Err(Errno::Einval);
        }
        let (page_id, generation) = self.alloc_page()?;
        let slot = self.slots.get_mut(page_id.0).ok_or(Errno::Einval)?;
        if let Some(dst) = slot.data.get_mut(..src.len()) {
            dst.copy_from_slice(src);
        } else {
            return Err(Errno::Einval);
        }
        Ok(BufferRef {
            page_id,
            offset: 0,
            len: src.len(),
            generation,
            gift,
        })
    }

    /// Increments the reference count for `buf` and returns a duplicate [`BufferRef`].
    ///
    /// Returns [`Errno::Einval`] if `buf` is stale or out of bounds, and
    /// [`Errno::Eoverflow`] if the reference count would overflow.
    pub fn clone_ref(&mut self, buf: BufferRef) -> Result<BufferRef, Errno> {
        let end = buf.end()?;
        if end > PAGE_BYTES {
            return Err(Errno::Einval);
        }
        let slot = self.slots.get_mut(buf.page_id.0).ok_or(Errno::Einval)?;
        if !slot.in_use || slot.generation != buf.generation || slot.refcount == 0 {
            return Err(Errno::Einval);
        }
        slot.refcount = slot.refcount.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.total_refs = self.total_refs.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(buf)
    }

    /// Releases one reference to `buf`.
    ///
    /// Returns `Ok(true)` if the page refcount dropped to zero and the page was
    /// reclaimed (zeroed and generation bumped), or `Ok(false)` if other
    /// references remain.
    pub fn release_ref(&mut self, buf: BufferRef) -> Result<bool, Errno> {
        let slot = self.slots.get_mut(buf.page_id.0).ok_or(Errno::Einval)?;
        if !slot.in_use || slot.generation != buf.generation || slot.refcount == 0 {
            return Err(Errno::Einval);
        }
        slot.refcount = slot.refcount.checked_sub(1).ok_or(Errno::Einval)?;
        self.total_refs = self.total_refs.checked_sub(1).ok_or(Errno::Einval)?;
        if slot.refcount == 0 {
            slot.data.fill(0);
            slot.in_use = false;
            slot.generation = slot.generation.wrapping_add(1);
            if slot.generation == 0 {
                slot.generation = 1;
            }
            self.allocated_pages = self.allocated_pages.checked_sub(1).ok_or(Errno::Einval)?;
            self.next_hint = buf.page_id.0;
            return Ok(true);
        }
        Ok(false)
    }

    /// Copies bytes referenced by `buf` into `dst`, returning the byte count copied.
    pub fn read_bytes(&self, buf: BufferRef, dst: &mut [u8]) -> Result<usize, Errno> {
        let slice = self.slice_for(buf)?;
        let n = core::cmp::min(slice.len(), dst.len());
        let src_part = slice.get(..n).ok_or(Errno::Einval)?;
        let dst_part = dst.get_mut(..n).ok_or(Errno::Einval)?;
        dst_part.copy_from_slice(src_part);
        Ok(n)
    }

    /// Returns a validated immutable byte slice for `buf`.
    pub fn slice_for(&self, buf: BufferRef) -> Result<&[u8], Errno> {
        let end = buf.end()?;
        if end > PAGE_BYTES {
            return Err(Errno::Einval);
        }
        let slot = self.slots.get(buf.page_id.0).ok_or(Errno::Einval)?;
        if !slot.in_use || slot.generation != buf.generation {
            return Err(Errno::Einval);
        }
        slot.data.get(buf.offset..end).ok_or(Errno::Einval)
    }

    /// Hashes pool metadata and all live page contents deterministically.
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.allocated_pages as u64);
        hasher.write_u64(self.total_refs as u64);
        for (idx, slot) in self.slots.iter().enumerate() {
            hasher.write_u64(idx as u64);
            hasher.write_bytes(&[u8::from(slot.in_use)]);
            if slot.in_use {
                hasher.write_u32(slot.generation);
                hasher.write_u32(slot.refcount);
                hasher.write_bytes(&slot.data);
            }
        }
    }
}

/// Fixed-capacity ring buffer of [`BufferRef`] descriptors for a single pipe.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PipeRing<const RING_CAP: usize> {
    slots: [Option<BufferRef>; RING_CAP],
    head: usize,
    tail: usize,
    len: usize,
    bytes: usize,
    readers_open: bool,
    writers_open: bool,
    nonblock: bool,
}

impl<const RING_CAP: usize> PipeRing<RING_CAP> {
    /// Creates an empty open pipe ring.
    #[must_use]
    pub const fn new(nonblock: bool) -> Self {
        Self {
            slots: [None; RING_CAP],
            head: 0,
            tail: 0,
            len: 0,
            bytes: 0,
            readers_open: true,
            writers_open: true,
            nonblock,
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
    pub const fn is_full(&self) -> bool {
        self.len >= RING_CAP
    }

    #[must_use]
    pub const fn available_bytes(&self) -> usize {
        self.bytes
    }

    #[must_use]
    pub const fn remaining_slots(&self) -> usize {
        RING_CAP.saturating_sub(self.len)
    }

    #[must_use]
    pub const fn readers_open(&self) -> bool {
        self.readers_open
    }

    #[must_use]
    pub const fn writers_open(&self) -> bool {
        self.writers_open
    }

    #[must_use]
    pub const fn is_nonblock(&self) -> bool {
        self.nonblock
    }

    /// Returns the `index`-th logical [`BufferRef`] starting from `head` (0 = oldest).
    pub fn get_logical(&self, index: usize) -> Option<BufferRef> {
        if index >= self.len || RING_CAP == 0 {
            return None;
        }
        let raw = self.head.checked_add(index)?;
        let slot_idx = raw.checked_rem(RING_CAP)?;
        self.slots.get(slot_idx).copied().flatten()
    }

    /// Peeks the front (oldest) [`BufferRef`].
    pub fn peek_front(&self) -> Option<BufferRef> {
        self.get_logical(0)
    }

    /// Replaces the front [`BufferRef`] in place (used for partial consumption).
    fn replace_front(&mut self, updated: BufferRef) -> Result<(), Errno> {
        if self.len == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.slots.get_mut(self.head).ok_or(Errno::Einval)?;
        let old = slot.ok_or(Errno::Einval)?;
        let without_old = self.bytes.checked_sub(old.len).ok_or(Errno::Eoverflow)?;
        let with_new = without_old
            .checked_add(updated.len)
            .ok_or(Errno::Eoverflow)?;
        *slot = Some(updated);
        self.bytes = with_new;
        Ok(())
    }

    /// Pushes a [`BufferRef`] onto the back (tail) of the ring.
    pub fn push_back(&mut self, buf: BufferRef) -> Result<(), Errno> {
        if RING_CAP == 0 || self.is_full() {
            return Err(Errno::Eagain);
        }
        let new_bytes = self.bytes.checked_add(buf.len).ok_or(Errno::Eoverflow)?;
        let slot = self.slots.get_mut(self.tail).ok_or(Errno::Einval)?;
        *slot = Some(buf);
        let next_raw = self.tail.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.tail = next_raw.checked_rem(RING_CAP).ok_or(Errno::Einval)?;
        self.len = self.len.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.bytes = new_bytes;
        Ok(())
    }

    /// Pops the front (oldest) [`BufferRef`] from the ring.
    pub fn pop_front(&mut self) -> Result<BufferRef, Errno> {
        if RING_CAP == 0 || self.len == 0 {
            return Err(Errno::Eagain);
        }
        let slot = self.slots.get_mut(self.head).ok_or(Errno::Einval)?;
        let buf = slot.take().ok_or(Errno::Einval)?;
        let next_raw = self.head.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.head = next_raw.checked_rem(RING_CAP).ok_or(Errno::Einval)?;
        self.len = self.len.checked_sub(1).ok_or(Errno::Einval)?;
        self.bytes = self.bytes.checked_sub(buf.len).ok_or(Errno::Einval)?;
        Ok(buf)
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.bytes as u64);
        hasher.write_bytes(&[
            u8::from(self.readers_open),
            u8::from(self.writers_open),
            u8::from(self.nonblock),
        ]);
        for i in 0..self.len {
            if let Some(b) = self.get_logical(i) {
                hasher.write_u64(b.page_id.0 as u64);
                hasher.write_u64(b.offset as u64);
                hasher.write_u64(b.len as u64);
                hasher.write_u32(b.generation);
                hasher.write_bytes(&[u8::from(b.gift)]);
            }
        }
    }
}

/// Deterministic zero-copy splice/tee/vmsplice subsystem combining a fixed
/// [`PagePool`] with a fixed table of [`PipeRing`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpliceSubsystem<
    const POOL_PAGES: usize = DEFAULT_POOL_PAGES,
    const PAGE_BYTES: usize = DEFAULT_PAGE_BYTES,
    const RING_CAP: usize = DEFAULT_PIPE_RING_CAP,
    const MAX_PIPES: usize = DEFAULT_MAX_PIPES,
> {
    pool: PagePool<POOL_PAGES, PAGE_BYTES>,
    pipes: [Option<PipeRing<RING_CAP>>; MAX_PIPES],
}

impl<
    const POOL_PAGES: usize,
    const PAGE_BYTES: usize,
    const RING_CAP: usize,
    const MAX_PIPES: usize,
> Default for SpliceSubsystem<POOL_PAGES, PAGE_BYTES, RING_CAP, MAX_PIPES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const POOL_PAGES: usize,
    const PAGE_BYTES: usize,
    const RING_CAP: usize,
    const MAX_PIPES: usize,
> SpliceSubsystem<POOL_PAGES, PAGE_BYTES, RING_CAP, MAX_PIPES>
{
    /// Creates a new empty splice subsystem.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pool: PagePool::new(),
            pipes: [None; MAX_PIPES],
        }
    }

    /// Returns a read-only reference to the backing [`PagePool`].
    #[must_use]
    pub const fn pool(&self) -> &PagePool<POOL_PAGES, PAGE_BYTES> {
        &self.pool
    }

    /// Allocates a new pipe slot in the subsystem.
    ///
    /// Returns [`Errno::Emfile`] if all `MAX_PIPES` slots are occupied.
    pub fn create_pipe(&mut self, nonblock: bool) -> Result<PipeId, Errno> {
        for (idx, slot) in self.pipes.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(PipeRing::new(nonblock));
                return Ok(PipeId(idx));
            }
        }
        Err(Errno::Emfile)
    }

    /// Closes both ends of `pipe` and releases every held [`BufferRef`].
    ///
    /// Returns the number of buffer references released.
    pub fn close_pipe(&mut self, pipe: PipeId) -> Result<usize, Errno> {
        let mut ring = self
            .pipes
            .get_mut(pipe.0)
            .ok_or(Errno::Ebadf)?
            .take()
            .ok_or(Errno::Ebadf)?;
        let mut released: usize = 0;
        while let Ok(buf) = ring.pop_front() {
            let _reclaimed = self.pool.release_ref(buf)?;
            released = released.checked_add(1).ok_or(Errno::Eoverflow)?;
        }
        Ok(released)
    }

    /// Closes the read end of `pipe` and releases all queued buffer references.
    pub fn close_read_end(&mut self, pipe: PipeId) -> Result<usize, Errno> {
        let mut released: usize = 0;
        loop {
            let next_buf = {
                let ring = self
                    .pipes
                    .get_mut(pipe.0)
                    .ok_or(Errno::Ebadf)?
                    .as_mut()
                    .ok_or(Errno::Ebadf)?;
                ring.readers_open = false;
                ring.pop_front().ok()
            };
            match next_buf {
                Some(buf) => {
                    let _reclaimed = self.pool.release_ref(buf)?;
                    released = released.checked_add(1).ok_or(Errno::Eoverflow)?;
                }
                None => break,
            }
        }
        Ok(released)
    }

    /// Closes the write end of `pipe` so readers observe EOF once drained.
    pub fn close_write_end(&mut self, pipe: PipeId) -> Result<(), Errno> {
        let ring = self
            .pipes
            .get_mut(pipe.0)
            .ok_or(Errno::Ebadf)?
            .as_mut()
            .ok_or(Errno::Ebadf)?;
        ring.writers_open = false;
        Ok(())
    }

    /// Returns a read-only reference to `pipe`'s ring state.
    pub fn pipe(&self, pipe: PipeId) -> Result<&PipeRing<RING_CAP>, Errno> {
        self.pipes
            .get(pipe.0)
            .ok_or(Errno::Ebadf)?
            .as_ref()
            .ok_or(Errno::Ebadf)
    }

    /// Number of queued [`BufferRef`]s in `pipe`.
    pub fn pipe_len(&self, pipe: PipeId) -> Result<usize, Errno> {
        Ok(self.pipe(pipe)?.len())
    }

    /// Total queued bytes in `pipe`.
    pub fn pipe_bytes(&self, pipe: PipeId) -> Result<usize, Errno> {
        Ok(self.pipe(pipe)?.available_bytes())
    }

    /// Returns the total bytes transferred across `slices` into `pipe` (`vmsplice(2)`).
    ///
    /// Empty slices are skipped. If the pipe ring fills up or the page pool is
    /// exhausted after importing some bytes, returns `Ok(transferred)`. If zero
    /// bytes could be imported, returns [`Errno::Eagain`] (ring full) or
    /// [`Errno::Enomem`] (pool exhausted).
    pub fn vmsplice_from_slices(
        &mut self,
        pipe: PipeId,
        slices: &[&[u8]],
        flags: SpliceFlags,
    ) -> Result<usize, Errno> {
        let gift = flags.is_gift();
        {
            let ring = self.pipe(pipe)?;
            if !ring.readers_open {
                return Err(Errno::Epipe);
            }
            if !ring.writers_open {
                return Err(Errno::Ebadf);
            }
        }

        if PAGE_BYTES == 0 {
            return Err(Errno::Einval);
        }

        let mut transferred: usize = 0;
        for &slice in slices {
            let mut cursor: usize = 0;
            while cursor < slice.len() {
                let remaining_in_slice = slice.len().checked_sub(cursor).ok_or(Errno::Eoverflow)?;
                let chunk_len = core::cmp::min(remaining_in_slice, PAGE_BYTES);

                let full = self.pipe(pipe)?.is_full();
                if full {
                    return if transferred > 0 {
                        Ok(transferred)
                    } else {
                        Err(Errno::Eagain)
                    };
                }

                let end = cursor.checked_add(chunk_len).ok_or(Errno::Eoverflow)?;
                let chunk = slice.get(cursor..end).ok_or(Errno::Einval)?;
                let buf = match self.pool.alloc_and_copy(chunk, gift) {
                    Ok(b) => b,
                    Err(Errno::Enomem) => {
                        return if transferred > 0 {
                            Ok(transferred)
                        } else {
                            Err(Errno::Enomem)
                        };
                    }
                    Err(e) => return Err(e),
                };

                let push_res = {
                    let ring = self
                        .pipes
                        .get_mut(pipe.0)
                        .ok_or(Errno::Ebadf)?
                        .as_mut()
                        .ok_or(Errno::Ebadf)?;
                    ring.push_back(buf)
                };
                if let Err(e) = push_res {
                    let _ = self.pool.release_ref(buf);
                    return if transferred > 0 {
                        Ok(transferred)
                    } else {
                        Err(e)
                    };
                }

                cursor = end;
                transferred = transferred.checked_add(chunk_len).ok_or(Errno::Eoverflow)?;
            }
        }

        Ok(transferred)
    }

    /// Reads up to `dst.len()` bytes from `pipe`, releasing fully consumed pages.
    ///
    /// Returns `Ok(0)` on EOF (empty pipe with closed write end), or
    /// [`Errno::Eagain`] when empty with an open write end.
    pub fn read_pipe(&mut self, pipe: PipeId, dst: &mut [u8]) -> Result<usize, Errno> {
        if dst.is_empty() {
            let _ = self.pipe(pipe)?;
            return Ok(0);
        }

        let mut total_read: usize = 0;
        while total_read < dst.len() {
            let front = {
                let ring = self.pipe(pipe)?;
                match ring.peek_front() {
                    Some(b) => b,
                    None => {
                        if total_read > 0 {
                            return Ok(total_read);
                        }
                        return if ring.writers_open {
                            Err(Errno::Eagain)
                        } else {
                            Ok(0)
                        };
                    }
                }
            };

            let space = dst.len().checked_sub(total_read).ok_or(Errno::Eoverflow)?;
            let take = core::cmp::min(space, front.len);
            let sub = front.subview(0, take)?;
            let dst_end = total_read.checked_add(take).ok_or(Errno::Eoverflow)?;
            let dst_slice = dst.get_mut(total_read..dst_end).ok_or(Errno::Einval)?;
            let copied = self.pool.read_bytes(sub, dst_slice)?;

            if copied == front.len {
                let popped = {
                    let ring = self
                        .pipes
                        .get_mut(pipe.0)
                        .ok_or(Errno::Ebadf)?
                        .as_mut()
                        .ok_or(Errno::Ebadf)?;
                    ring.pop_front()?
                };
                let _reclaimed = self.pool.release_ref(popped)?;
            } else {
                let new_len = front.len.checked_sub(copied).ok_or(Errno::Einval)?;
                let updated = front.subview(copied, new_len)?;
                let ring = self
                    .pipes
                    .get_mut(pipe.0)
                    .ok_or(Errno::Ebadf)?
                    .as_mut()
                    .ok_or(Errno::Ebadf)?;
                ring.replace_front(updated)?;
            }

            total_read = total_read.checked_add(copied).ok_or(Errno::Eoverflow)?;
        }

        Ok(total_read)
    }

    /// Zero-copy `splice(2)` between two pipes.
    ///
    /// Moves up to `len` bytes of [`BufferRef`]s from `src` to `dst` without
    /// copying page payloads. When `len` stops inside a buffer, the reference
    /// is split: `dst` receives a cloned ref to the prefix view and `src`
    /// keeps the remainder view in place.
    pub fn splice_pipe_to_pipe(
        &mut self,
        src: PipeId,
        dst: PipeId,
        len: usize,
        _flags: SpliceFlags,
    ) -> Result<usize, Errno> {
        if src == dst {
            return Err(Errno::Einval);
        }
        {
            let _ = self.pipe(src)?;
            let dst_ring = self.pipe(dst)?;
            if !dst_ring.readers_open {
                return Err(Errno::Epipe);
            }
            if !dst_ring.writers_open {
                return Err(Errno::Ebadf);
            }
        }
        if len == 0 {
            return Ok(0);
        }

        let mut moved: usize = 0;
        while moved < len {
            let (front, dst_full, src_writers_open) = {
                let src_ring = self.pipe(src)?;
                let dst_ring = self.pipe(dst)?;
                (
                    src_ring.peek_front(),
                    dst_ring.is_full(),
                    src_ring.writers_open,
                )
            };

            let front = match front {
                Some(b) => b,
                None => {
                    if moved > 0 {
                        return Ok(moved);
                    }
                    return if src_writers_open {
                        Err(Errno::Eagain)
                    } else {
                        Ok(0)
                    };
                }
            };

            if dst_full {
                return if moved > 0 {
                    Ok(moved)
                } else {
                    Err(Errno::Eagain)
                };
            }

            let remaining = len.checked_sub(moved).ok_or(Errno::Eoverflow)?;
            if front.len <= remaining {
                let popped = {
                    let src_ring = self
                        .pipes
                        .get_mut(src.0)
                        .ok_or(Errno::Ebadf)?
                        .as_mut()
                        .ok_or(Errno::Ebadf)?;
                    src_ring.pop_front()?
                };
                let dst_ring = self
                    .pipes
                    .get_mut(dst.0)
                    .ok_or(Errno::Ebadf)?
                    .as_mut()
                    .ok_or(Errno::Ebadf)?;
                dst_ring.push_back(popped)?;
                moved = moved.checked_add(popped.len).ok_or(Errno::Eoverflow)?;
            } else {
                let head_view = front.subview(0, remaining)?;
                let tail_len = front.len.checked_sub(remaining).ok_or(Errno::Einval)?;
                let tail_view = front.subview(remaining, tail_len)?;

                let cloned_head = self.pool.clone_ref(head_view)?;
                let push_res = {
                    let dst_ring = self
                        .pipes
                        .get_mut(dst.0)
                        .ok_or(Errno::Ebadf)?
                        .as_mut()
                        .ok_or(Errno::Ebadf)?;
                    dst_ring.push_back(cloned_head)
                };
                if let Err(e) = push_res {
                    let _ = self.pool.release_ref(cloned_head);
                    return if moved > 0 { Ok(moved) } else { Err(e) };
                }

                let src_ring = self
                    .pipes
                    .get_mut(src.0)
                    .ok_or(Errno::Ebadf)?
                    .as_mut()
                    .ok_or(Errno::Ebadf)?;
                src_ring.replace_front(tail_view)?;
                moved = moved.checked_add(remaining).ok_or(Errno::Eoverflow)?;
            }
        }

        Ok(moved)
    }

    /// Splices up to `len` bytes from a slice-backed endpoint into `dst`.
    pub fn splice_slice_to_pipe(
        &mut self,
        src: &[u8],
        dst: PipeId,
        len: usize,
        flags: SpliceFlags,
    ) -> Result<usize, Errno> {
        let take = core::cmp::min(src.len(), len);
        let bounded = src.get(..take).ok_or(Errno::Einval)?;
        let slices = [bounded];
        self.vmsplice_from_slices(dst, &slices, flags)
    }

    /// Splices up to `len` bytes from `src` pipe into a slice-backed endpoint.
    pub fn splice_pipe_to_slice(
        &mut self,
        src: PipeId,
        dst: &mut [u8],
        len: usize,
        _flags: SpliceFlags,
    ) -> Result<usize, Errno> {
        let take = core::cmp::min(dst.len(), len);
        let bounded = dst.get_mut(..take).ok_or(Errno::Einval)?;
        self.read_pipe(src, bounded)
    }

    /// Non-destructive zero-copy `tee(2)` between two pipes.
    ///
    /// Duplicates up to `len` bytes of [`BufferRef`]s from `src` into `dst`
    /// by incrementing page reference counts. `src` remains completely intact.
    pub fn tee(
        &mut self,
        src: PipeId,
        dst: PipeId,
        len: usize,
        _flags: SpliceFlags,
    ) -> Result<usize, Errno> {
        if src == dst {
            return Err(Errno::Einval);
        }
        let (src_len, src_writers_open) = {
            let src_ring = self.pipe(src)?;
            let dst_ring = self.pipe(dst)?;
            if !dst_ring.readers_open {
                return Err(Errno::Epipe);
            }
            if !dst_ring.writers_open {
                return Err(Errno::Ebadf);
            }
            (src_ring.len(), src_ring.writers_open)
        };

        if len == 0 {
            return Ok(0);
        }
        if src_len == 0 {
            return if src_writers_open {
                Err(Errno::Eagain)
            } else {
                Ok(0)
            };
        }

        let mut duplicated: usize = 0;
        for idx in 0..src_len {
            if duplicated >= len {
                break;
            }
            let (buf, dst_full) = {
                let src_ring = self.pipe(src)?;
                let dst_ring = self.pipe(dst)?;
                (src_ring.get_logical(idx), dst_ring.is_full())
            };
            let buf = match buf {
                Some(b) => b,
                None => break,
            };
            if dst_full {
                return if duplicated > 0 {
                    Ok(duplicated)
                } else {
                    Err(Errno::Eagain)
                };
            }

            let remaining = len.checked_sub(duplicated).ok_or(Errno::Eoverflow)?;
            let take = core::cmp::min(buf.len, remaining);
            let sub = buf.subview(0, take)?;
            let cloned = self.pool.clone_ref(sub)?;

            let push_res = {
                let dst_ring = self
                    .pipes
                    .get_mut(dst.0)
                    .ok_or(Errno::Ebadf)?
                    .as_mut()
                    .ok_or(Errno::Ebadf)?;
                dst_ring.push_back(cloned)
            };
            if let Err(e) = push_res {
                let _ = self.pool.release_ref(cloned);
                return if duplicated > 0 {
                    Ok(duplicated)
                } else {
                    Err(e)
                };
            }

            duplicated = duplicated.checked_add(take).ok_or(Errno::Eoverflow)?;
        }

        Ok(duplicated)
    }

    /// Computes a deterministic FNV-1a digest of the entire pool and pipe state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.pool.hash_into(&mut hasher);
        for (idx, maybe_pipe) in self.pipes.iter().enumerate() {
            hasher.write_u64(idx as u64);
            match maybe_pipe {
                Some(ring) => {
                    hasher.write_bytes(&[1]);
                    ring.hash_into(&mut hasher);
                }
                None => {
                    hasher.write_bytes(&[0]);
                }
            }
        }
        hasher.finish()
    }
}
