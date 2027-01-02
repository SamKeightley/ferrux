//! Deterministic Ring-A `/proc` virtual filesystem generator for Ferrux.
//!
//! Renders standard Linux procfs text files into caller-provided byte buffers
//! with exact offset/EOF semantics, zero heap allocation, `#![no_std]`, and
//! `#![forbid(unsafe_code)]`.
//!
//! Supported virtual files:
//! - `version` (`7.4.0-ferrux`)
//! - `cmdline`
//! - `meminfo`
//! - `cpuinfo`
//! - `uptime`
//! - `stat`
//! - `maps` (also `self/maps`)
//! - `mounts` (also `self/mounts`)
//! - `self/status` (also `status`)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};
use core::str;
use ferrux_types::{
    DeterministicHasher, Errno, GenId, Gid, LogicalTick, Pid, ProtFlags, Uid, VirtAddr,
};
use ferrux_vfs::{
    FileStat, Inode as VfsInode, MAX_FILE_BYTES as VFS_MAX_FILE_BYTES,
    MAX_PATH_LEN as VFS_MAX_PATH_LEN, S_IFREG, VfsState,
};

/// Filesystem type identifier reported in `/proc/mounts`.
pub const VFS_FSTYPE: &str = "proc";
/// Default mount target path for `procfs`.
pub const DEFAULT_MOUNT_TARGET: &str = "/proc";

/// Default kernel release string emitted by `/proc/version`.
pub const KERNEL_VERSION: &str = "7.4.0-ferrux";

/// Maximum byte length of `/proc/cmdline`.
pub const MAX_CMDLINE_LEN: usize = 256;

/// Maximum byte length of a VMA pathname label or mount field.
pub const MAX_LABEL_LEN: usize = 64;

/// Maximum byte length of a short field (filesystem type, CPU vendor).
pub const MAX_SHORT_LEN: usize = 32;

/// Maximum byte length of a process `Name:` field (matching Linux `TASK_COMM_LEN`).
pub const MAX_COMM_LEN: usize = 16;

/// Maximum number of memory mapping entries stored in [`Procfs`].
pub const MAX_MAPS: usize = 32;

/// Maximum number of mount entries stored in [`Procfs`].
pub const MAX_MOUNTS: usize = 16;

const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_CENTISEC: u64 = 10_000_000;

/// Fixed-capacity UTF-8 text buffer with zero heap allocation.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct FixedText<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> fmt::Debug for FixedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FixedText").field(&self.as_str()).finish()
    }
}

impl<const N: usize> Default for FixedText<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> FixedText<N> {
    /// Creates an empty text buffer.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    /// Copies UTF-8 text into a fixed-capacity buffer, failing with [`Errno::Enametoolong`]-equivalent
    /// [`Errno::Einval`] if `s.len() > N` or it contains a NUL byte.
    pub fn try_from_str(s: &str) -> Result<Self, Errno> {
        let mut out = Self::empty();
        out.set(s)?;
        Ok(out)
    }

    /// Replaces the stored UTF-8 text. Rejects strings longer than `N` or containing NUL bytes.
    pub fn set(&mut self, s: &str) -> Result<(), Errno> {
        let bytes = s.as_bytes();
        if bytes.len() > N || bytes.contains(&0) {
            return Err(Errno::Einval);
        }
        let mut next = [0u8; N];
        for (dst, src) in next.iter_mut().zip(bytes.iter().copied()) {
            *dst = src;
        }
        self.buf = next;
        self.len = bytes.len();
        Ok(())
    }

    /// Returns the stored bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Returns the stored text as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Returns `true` when the buffer holds zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the number of stored bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        let len_u32 = u32::try_from(self.len).unwrap_or(u32::MAX);
        hasher.write_u32(len_u32);
        hasher.write_bytes(self.as_bytes());
    }
}

/// Virtual files served by [`Procfs`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ProcFile {
    Version,
    Cmdline,
    Meminfo,
    Cpuinfo,
    Uptime,
    Stat,
    Maps,
    Mounts,
    SelfStatus,
}

impl ProcFile {
    /// All canonical virtual files supported by [`Procfs`].
    pub const ALL: [ProcFile; 9] = [
        Self::Version,
        Self::Cmdline,
        Self::Meminfo,
        Self::Cpuinfo,
        Self::Uptime,
        Self::Stat,
        Self::Maps,
        Self::Mounts,
        Self::SelfStatus,
    ];

    /// Resolves a procfs path (with or without a leading `/proc/` or `/` prefix).
    pub fn from_path(path: &str) -> Result<Self, Errno> {
        let trimmed = path
            .strip_prefix("/proc/")
            .or_else(|| path.strip_prefix('/'))
            .unwrap_or(path);
        match trimmed {
            "version" => Ok(Self::Version),
            "cmdline" => Ok(Self::Cmdline),
            "meminfo" => Ok(Self::Meminfo),
            "cpuinfo" => Ok(Self::Cpuinfo),
            "uptime" => Ok(Self::Uptime),
            "stat" => Ok(Self::Stat),
            "maps" | "self/maps" => Ok(Self::Maps),
            "mounts" | "self/mounts" => Ok(Self::Mounts),
            "self/status" | "status" => Ok(Self::SelfStatus),
            _ => Err(Errno::Enoent),
        }
    }

    /// Returns the canonical path relative to `/proc/`.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Cmdline => "cmdline",
            Self::Meminfo => "meminfo",
            Self::Cpuinfo => "cpuinfo",
            Self::Uptime => "uptime",
            Self::Stat => "stat",
            Self::Maps => "maps",
            Self::Mounts => "mounts",
            Self::SelfStatus => "self/status",
        }
    }

    /// Returns a deterministic non-zero inode number for `ferrux_vfs::FileStat`.
    #[must_use]
    pub const fn vfs_ino(self) -> u64 {
        match self {
            Self::Version => 1,
            Self::Cmdline => 2,
            Self::Meminfo => 3,
            Self::Cpuinfo => 4,
            Self::Uptime => 5,
            Self::Stat => 6,
            Self::Maps => 7,
            Self::Mounts => 8,
            Self::SelfStatus => 9,
        }
    }
}

/// Core real Linux `/proc` views required for deterministic system introspection.
pub const CORE_VIEWS: [ProcFile; 5] = [
    ProcFile::Stat,
    ProcFile::Meminfo,
    ProcFile::Maps,
    ProcFile::Cmdline,
    ProcFile::Mounts,
];

/// Snapshot of system memory counters rendered in `/proc/meminfo` (all values in KiB).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MemSnapshot {
    pub mem_total_kb: u64,
    pub mem_free_kb: u64,
    pub mem_available_kb: u64,
    pub buffers_kb: u64,
    pub cached_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

impl Default for MemSnapshot {
    fn default() -> Self {
        Self {
            mem_total_kb: 262_144,
            mem_free_kb: 196_608,
            mem_available_kb: 212_992,
            buffers_kb: 4_096,
            cached_kb: 12_288,
            swap_total_kb: 0,
            swap_free_kb: 0,
        }
    }
}

impl MemSnapshot {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.mem_total_kb);
        hasher.write_u64(self.mem_free_kb);
        hasher.write_u64(self.mem_available_kb);
        hasher.write_u64(self.buffers_kb);
        hasher.write_u64(self.cached_kb);
        hasher.write_u64(self.swap_total_kb);
        hasher.write_u64(self.swap_free_kb);
    }
}

/// Snapshot of virtual CPU metadata rendered in `/proc/cpuinfo`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CpuSnapshot {
    pub processor_count: u32,
    pub vendor: FixedText<MAX_SHORT_LEN>,
    pub model_name: FixedText<MAX_LABEL_LEN>,
    pub mhz: u32,
    pub cache_size_kb: u32,
}

impl Default for CpuSnapshot {
    fn default() -> Self {
        let mut vendor = FixedText::empty();
        let _ = vendor.set("Ferrux");
        let mut model_name = FixedText::empty();
        let _ = model_name.set("Ferrux Deterministic Virtual CPU");
        Self {
            processor_count: 1,
            vendor,
            model_name,
            mhz: 2000,
            cache_size_kb: 4096,
        }
    }
}

impl CpuSnapshot {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.processor_count);
        self.vendor.hash_into(hasher);
        self.model_name.hash_into(hasher);
        hasher.write_u32(self.mhz);
        hasher.write_u32(self.cache_size_kb);
    }
}

/// Snapshot of system uptime and idle time rendered in `/proc/uptime`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct UptimeSnapshot {
    pub uptime_secs: u64,
    pub uptime_centisecs: u8,
    pub idle_secs: u64,
    pub idle_centisecs: u8,
}

impl UptimeSnapshot {
    /// Converts deterministic [`LogicalTick`] values (nanoseconds) into `/proc/uptime` fields.
    #[must_use]
    pub const fn from_ticks(uptime: LogicalTick, idle: LogicalTick) -> Self {
        let up_s = match uptime.0.checked_div(NANOS_PER_SEC) {
            Some(v) => v,
            None => 0,
        };
        let up_rem = match uptime.0.checked_rem(NANOS_PER_SEC) {
            Some(v) => v,
            None => 0,
        };
        let up_cs = match up_rem.checked_div(NANOS_PER_CENTISEC) {
            Some(v) => v as u8,
            None => 0,
        };

        let id_s = match idle.0.checked_div(NANOS_PER_SEC) {
            Some(v) => v,
            None => 0,
        };
        let id_rem = match idle.0.checked_rem(NANOS_PER_SEC) {
            Some(v) => v,
            None => 0,
        };
        let id_cs = match id_rem.checked_div(NANOS_PER_CENTISEC) {
            Some(v) => v as u8,
            None => 0,
        };

        Self {
            uptime_secs: up_s,
            uptime_centisecs: up_cs,
            idle_secs: id_s,
            idle_centisecs: id_cs,
        }
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.uptime_secs);
        hasher.write_bytes(&[self.uptime_centisecs]);
        hasher.write_u64(self.idle_secs);
        hasher.write_bytes(&[self.idle_centisecs]);
    }
}

/// Snapshot of aggregate kernel statistics rendered in `/proc/stat`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct StatSnapshot {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub intr: u64,
    pub ctxt: u64,
    pub btime: u64,
    pub processes: u64,
    pub procs_running: u32,
    pub procs_blocked: u32,
}

impl StatSnapshot {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.user);
        hasher.write_u64(self.nice);
        hasher.write_u64(self.system);
        hasher.write_u64(self.idle);
        hasher.write_u64(self.iowait);
        hasher.write_u64(self.irq);
        hasher.write_u64(self.softirq);
        hasher.write_u64(self.intr);
        hasher.write_u64(self.ctxt);
        hasher.write_u64(self.btime);
        hasher.write_u64(self.processes);
        hasher.write_u32(self.procs_running);
        hasher.write_u32(self.procs_blocked);
    }
}

/// Single virtual memory area entry rendered in `/proc/maps` (or `/proc/self/maps`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MapEntry {
    pub start: VirtAddr,
    pub end: VirtAddr,
    pub perms: ProtFlags,
    pub private: bool,
    pub offset: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    pub label: FixedText<MAX_LABEL_LEN>,
}

impl MapEntry {
    /// Creates a new VMA mapping entry.
    pub fn new(
        start: VirtAddr,
        end: VirtAddr,
        perms: ProtFlags,
        private: bool,
        offset: u64,
        label: &str,
    ) -> Result<Self, Errno> {
        if start >= end {
            return Err(Errno::Einval);
        }
        Ok(Self {
            start,
            end,
            perms,
            private,
            offset,
            dev_major: 0,
            dev_minor: 0,
            inode: 0,
            label: FixedText::try_from_str(label)?,
        })
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.start.0);
        hasher.write_u64(self.end.0);
        let perm_bits = u8::from(self.perms.read)
            | (u8::from(self.perms.write) << 1)
            | (u8::from(self.perms.exec) << 2)
            | (u8::from(self.private) << 3);
        hasher.write_bytes(&[perm_bits]);
        hasher.write_u64(self.offset);
        hasher.write_u32(self.dev_major);
        hasher.write_u32(self.dev_minor);
        hasher.write_u64(self.inode);
        self.label.hash_into(hasher);
    }
}

/// Single filesystem mount entry rendered in `/proc/mounts`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub source: FixedText<MAX_LABEL_LEN>,
    pub target: FixedText<MAX_LABEL_LEN>,
    pub fstype: FixedText<MAX_SHORT_LEN>,
    pub options: FixedText<MAX_LABEL_LEN>,
    pub dump: u8,
    pub pass: u8,
}

impl MountEntry {
    /// Creates a new mount table entry.
    pub fn new(source: &str, target: &str, fstype: &str, options: &str) -> Result<Self, Errno> {
        Ok(Self {
            source: FixedText::try_from_str(source)?,
            target: FixedText::try_from_str(target)?,
            fstype: FixedText::try_from_str(fstype)?,
            options: FixedText::try_from_str(options)?,
            dump: 0,
            pass: 0,
        })
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.source.hash_into(hasher);
        self.target.hash_into(hasher);
        self.fstype.hash_into(hasher);
        self.options.hash_into(hasher);
        hasher.write_bytes(&[self.dump, self.pass]);
    }
}

/// Process scheduling state code emitted in `/proc/self/status`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub enum TaskState {
    #[default]
    Running,
    Sleeping,
    Stopped,
    Zombie,
}

impl TaskState {
    #[must_use]
    pub const fn code(self) -> char {
        match self {
            Self::Running => 'R',
            Self::Sleeping => 'S',
            Self::Stopped => 'T',
            Self::Zombie => 'Z',
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Sleeping => "sleeping",
            Self::Stopped => "stopped",
            Self::Zombie => "zombie",
        }
    }

    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Running => 0,
            Self::Sleeping => 1,
            Self::Stopped => 2,
            Self::Zombie => 3,
        }
    }
}

/// Snapshot of current task metadata rendered in `/proc/self/status`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SelfStatus {
    pub name: FixedText<MAX_COMM_LEN>,
    pub state: TaskState,
    pub tgid: Pid,
    pub pid: Pid,
    pub ppid: Pid,
    pub tracer_pid: Pid,
    pub uid: Uid,
    pub euid: Uid,
    pub gid: Gid,
    pub egid: Gid,
    pub threads: u32,
    pub vm_size_kb: u64,
    pub vm_rss_kb: u64,
}

impl Default for SelfStatus {
    fn default() -> Self {
        let mut name = FixedText::empty();
        let _ = name.set("init");
        Self {
            name,
            state: TaskState::Running,
            tgid: Pid(1),
            pid: Pid(1),
            ppid: Pid(0),
            tracer_pid: Pid(0),
            uid: Uid(0),
            euid: Uid(0),
            gid: Gid(0),
            egid: Gid(0),
            threads: 1,
            vm_size_kb: 0,
            vm_rss_kb: 0,
        }
    }
}

impl SelfStatus {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        self.name.hash_into(hasher);
        hasher.write_bytes(&[self.state.discriminant()]);
        hasher.write_u32(self.tgid.0);
        hasher.write_u32(self.pid.0);
        hasher.write_u32(self.ppid.0);
        hasher.write_u32(self.tracer_pid.0);
        hasher.write_u32(self.uid.0);
        hasher.write_u32(self.euid.0);
        hasher.write_u32(self.gid.0);
        hasher.write_u32(self.egid.0);
        hasher.write_u32(self.threads);
        hasher.write_u64(self.vm_size_kb);
        hasher.write_u64(self.vm_rss_kb);
    }
}

/// Streaming `core::fmt::Write` adapter that skips `offset` bytes and copies
/// up to `out.len()` bytes into the caller-provided buffer.
struct OffsetWriter<'a> {
    out: &'a mut [u8],
    offset: usize,
    seen: usize,
    written: usize,
}

impl<'a> OffsetWriter<'a> {
    fn new(out: &'a mut [u8], offset: usize) -> Self {
        Self {
            out,
            offset,
            seen: 0,
            written: 0,
        }
    }
}

impl Write for OffsetWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let start = if self.seen < self.offset {
            let skip = self.offset.saturating_sub(self.seen);
            if skip >= bytes.len() {
                self.seen = self.seen.saturating_add(bytes.len());
                return Ok(());
            }
            skip
        } else {
            0
        };
        if let Some(tail) = bytes.get(start..) {
            for &b in tail {
                if let Some(slot) = self.out.get_mut(self.written) {
                    *slot = b;
                    self.written = self.written.saturating_add(1);
                } else {
                    break;
                }
            }
        }
        self.seen = self.seen.saturating_add(bytes.len());
        Ok(())
    }
}

/// Counter-only `core::fmt::Write` adapter to compute exact rendered byte length.
struct CountingWriter {
    len: usize,
}

impl Write for CountingWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.len = self.len.saturating_add(s.len());
        Ok(())
    }
}

/// Deterministic `/proc` virtual file generator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Procfs {
    version: FixedText<MAX_LABEL_LEN>,
    cmdline: FixedText<MAX_CMDLINE_LEN>,
    meminfo: MemSnapshot,
    cpuinfo: CpuSnapshot,
    uptime: UptimeSnapshot,
    stat: StatSnapshot,
    maps: [Option<MapEntry>; MAX_MAPS],
    map_count: usize,
    mounts: [Option<MountEntry>; MAX_MOUNTS],
    mount_count: usize,
    self_status: SelfStatus,
}

impl Default for Procfs {
    fn default() -> Self {
        Self::new()
    }
}

impl Procfs {
    /// Creates a new deterministic `/proc` generator initialized with `7.4.0-ferrux`
    /// and sensible default snapshots.
    #[must_use]
    pub fn new() -> Self {
        let mut version = FixedText::empty();
        let _ = version.set(KERNEL_VERSION);
        Self {
            version,
            cmdline: FixedText::empty(),
            meminfo: MemSnapshot::default(),
            cpuinfo: CpuSnapshot::default(),
            uptime: UptimeSnapshot::default(),
            stat: StatSnapshot::default(),
            maps: [const { None }; MAX_MAPS],
            map_count: 0,
            mounts: [const { None }; MAX_MOUNTS],
            mount_count: 0,
            self_status: SelfStatus::default(),
        }
    }

    /// Sets the kernel version string emitted by `/proc/version`.
    pub fn set_version(&mut self, version: &str) -> Result<(), Errno> {
        self.version.set(version)
    }

    /// Sets the kernel command line emitted by `/proc/cmdline`.
    pub fn set_cmdline(&mut self, cmdline: &str) -> Result<(), Errno> {
        self.cmdline.set(cmdline)
    }

    /// Updates `/proc/meminfo` counters.
    pub fn set_meminfo(&mut self, meminfo: MemSnapshot) {
        self.meminfo = meminfo;
    }

    /// Updates `/proc/cpuinfo` metadata.
    pub fn set_cpuinfo(&mut self, cpuinfo: CpuSnapshot) {
        self.cpuinfo = cpuinfo;
    }

    /// Updates `/proc/uptime` counters.
    pub fn set_uptime(&mut self, uptime: UptimeSnapshot) {
        self.uptime = uptime;
    }

    /// Updates `/proc/stat` aggregate counters.
    pub fn set_stat(&mut self, stat: StatSnapshot) {
        self.stat = stat;
    }

    /// Updates `/proc/self/status` task metadata.
    pub fn set_self_status(&mut self, status: SelfStatus) {
        self.self_status = status;
    }

    /// Appends a mapping entry for `/proc/maps`.
    pub fn add_map(&mut self, entry: MapEntry) -> Result<(), Errno> {
        let slot = self.maps.get_mut(self.map_count).ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        self.map_count = self.map_count.saturating_add(1);
        Ok(())
    }

    /// Clears all mapping entries.
    pub fn clear_maps(&mut self) {
        self.maps = [const { None }; MAX_MAPS];
        self.map_count = 0;
    }

    /// Appends a mount entry for `/proc/mounts`.
    pub fn add_mount(&mut self, entry: MountEntry) -> Result<(), Errno> {
        let slot = self.mounts.get_mut(self.mount_count).ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        self.mount_count = self.mount_count.saturating_add(1);
        Ok(())
    }

    /// Clears all mount entries.
    pub fn clear_mounts(&mut self) {
        self.mounts = [const { None }; MAX_MOUNTS];
        self.mount_count = 0;
    }

    /// Returns the number of configured `/proc/maps` entries.
    #[must_use]
    pub const fn map_count(&self) -> usize {
        self.map_count
    }

    /// Returns the number of configured `/proc/mounts` entries.
    #[must_use]
    pub const fn mount_count(&self) -> usize {
        self.mount_count
    }

    /// Computes the exact rendered byte length of `file`.
    pub fn render_len(&self, file: ProcFile) -> Result<usize, Errno> {
        let mut counter = CountingWriter { len: 0 };
        self.render_to(file, &mut counter).map_err(|_| Errno::Eio)?;
        Ok(counter.len)
    }

    /// Reads `file` starting at byte `offset` into `out`, returning the number of bytes copied.
    ///
    /// Returns `Ok(0)` at EOF (when `offset` is at or past the end of the rendered content)
    /// or when `out` is empty.
    pub fn read_file(&self, file: ProcFile, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut writer = OffsetWriter::new(out, offset);
        self.render_to(file, &mut writer).map_err(|_| Errno::Eio)?;
        Ok(writer.written)
    }

    /// Resolves `path` via [`ProcFile::from_path`] and reads from `offset` into `out`.
    pub fn read_path(&self, path: &str, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let file = ProcFile::from_path(path)?;
        self.read_file(file, offset, out)
    }

    /// VFS adapter: returns read-only `ferrux_vfs::FileStat` metadata for `file`.
    pub fn vfs_stat(&self, file: ProcFile) -> Result<FileStat, Errno> {
        let len = self.render_len(file)?;
        let size = u64::try_from(len).unwrap_or(0);
        Ok(FileStat {
            ino: file.vfs_ino(),
            mode: S_IFREG | 0o444,
            nlink: 1,
            size,
            rdev: 0,
            blksize: u64::try_from(VFS_MAX_FILE_BYTES).unwrap_or(512),
            blocks: size.div_ceil(512),
        })
    }

    /// VFS adapter: resolves `path` and returns read-only `ferrux_vfs::FileStat` metadata.
    pub fn vfs_stat_path(&self, path: &str) -> Result<FileStat, Errno> {
        let file = ProcFile::from_path(path)?;
        self.vfs_stat(file)
    }

    /// VFS adapter: reads up to `max_len.min(256)` bytes starting at `offset`,
    /// matching the return layout of `ferrux_vfs::VfsState::sys_read`.
    pub fn vfs_read(
        &self,
        file: ProcFile,
        offset: usize,
        max_len: usize,
    ) -> Result<([u8; 256], usize), Errno> {
        let capped = max_len.min(256);
        let mut out = [0u8; 256];
        let dst = out.get_mut(..capped).ok_or(Errno::Einval)?;
        let n = self.read_file(file, offset, dst)?;
        Ok((out, n))
    }

    /// VFS adapter: resolves `path` and reads up to `max_len.min(256)` bytes starting at `offset`.
    pub fn vfs_read_path(
        &self,
        path: &str,
        offset: usize,
        max_len: usize,
    ) -> Result<([u8; 256], usize), Errno> {
        let file = ProcFile::from_path(path)?;
        self.vfs_read(file, offset, max_len)
    }

    /// Materializes a single `/proc/<path>` virtual file snapshot into `vfs`.
    /// Fails with `Errno::Enospc` if the rendered content exceeds `ferrux_vfs::MAX_FILE_BYTES`.
    pub fn export_to_vfs(
        &self,
        vfs: &mut VfsState,
        file: ProcFile,
    ) -> Result<GenId<VfsInode>, Errno> {
        let prefix = b"/proc/";
        let rel = file.path().as_bytes();
        let path_total = prefix.len().checked_add(rel.len()).ok_or(Errno::Einval)?;
        if path_total > VFS_MAX_PATH_LEN {
            return Err(Errno::Einval);
        }
        let mut path_buf = [0u8; VFS_MAX_PATH_LEN];
        if let Some(dst) = path_buf.get_mut(..prefix.len()) {
            dst.copy_from_slice(prefix);
        } else {
            return Err(Errno::Einval);
        }
        if let Some(dst) = path_buf.get_mut(prefix.len()..path_total) {
            dst.copy_from_slice(rel);
        } else {
            return Err(Errno::Einval);
        }
        let full_path = path_buf.get(..path_total).ok_or(Errno::Einval)?;

        let total_len = self.render_len(file)?;
        if total_len > VFS_MAX_FILE_BYTES {
            return Err(Errno::Enospc);
        }
        let mut content = [0u8; VFS_MAX_FILE_BYTES];
        let dst = content.get_mut(..total_len).ok_or(Errno::Enospc)?;
        let n = self.read_file(file, 0, dst)?;
        let slice = content.get(..n).ok_or(Errno::Eio)?;
        vfs.create_static_file(full_path, slice)
    }

    /// Idempotently exports all [`CORE_VIEWS`] (`stat`, `meminfo`, `maps`, `cmdline`, `mounts`)
    /// into `vfs`, skipping any path that already exists. Returns the number of newly created inodes.
    pub fn export_core_views(&self, vfs: &mut VfsState) -> Result<usize, Errno> {
        let mut created = 0usize;
        for file in CORE_VIEWS {
            match self.export_to_vfs(vfs, file) {
                Ok(_) => created = created.saturating_add(1),
                Err(Errno::Eexist) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(created)
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the entire procfs state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.version.hash_into(&mut hasher);
        self.cmdline.hash_into(&mut hasher);
        self.meminfo.hash_into(&mut hasher);
        self.cpuinfo.hash_into(&mut hasher);
        self.uptime.hash_into(&mut hasher);
        self.stat.hash_into(&mut hasher);

        let map_count_u32 = u32::try_from(self.map_count).unwrap_or(u32::MAX);
        hasher.write_u32(map_count_u32);
        for entry in self.maps.iter().take(self.map_count).flatten() {
            entry.hash_into(&mut hasher);
        }

        let mount_count_u32 = u32::try_from(self.mount_count).unwrap_or(u32::MAX);
        hasher.write_u32(mount_count_u32);
        for entry in self.mounts.iter().take(self.mount_count).flatten() {
            entry.hash_into(&mut hasher);
        }

        self.self_status.hash_into(&mut hasher);
        hasher.finish()
    }

    fn render_to<W: Write>(&self, file: ProcFile, w: &mut W) -> fmt::Result {
        match file {
            ProcFile::Version => self.render_version(w),
            ProcFile::Cmdline => self.render_cmdline(w),
            ProcFile::Meminfo => self.render_meminfo(w),
            ProcFile::Cpuinfo => self.render_cpuinfo(w),
            ProcFile::Uptime => self.render_uptime(w),
            ProcFile::Stat => self.render_stat(w),
            ProcFile::Maps => self.render_maps(w),
            ProcFile::Mounts => self.render_mounts(w),
            ProcFile::SelfStatus => self.render_self_status(w),
        }
    }

    fn render_version<W: Write>(&self, w: &mut W) -> fmt::Result {
        writeln!(
            w,
            "Linux version {} (ferrux@deterministic) (rustc 1.101.0) #1 SMP PREEMPT_DYNAMIC",
            self.version.as_str()
        )
    }

    fn render_cmdline<W: Write>(&self, w: &mut W) -> fmt::Result {
        if self.cmdline.is_empty() {
            w.write_str("\n")
        } else {
            writeln!(w, "{}", self.cmdline.as_str())
        }
    }

    fn render_meminfo<W: Write>(&self, w: &mut W) -> fmt::Result {
        let m = &self.meminfo;
        writeln!(w, "MemTotal:       {:8} kB", m.mem_total_kb)?;
        writeln!(w, "MemFree:        {:8} kB", m.mem_free_kb)?;
        writeln!(w, "MemAvailable:   {:8} kB", m.mem_available_kb)?;
        writeln!(w, "Buffers:        {:8} kB", m.buffers_kb)?;
        writeln!(w, "Cached:         {:8} kB", m.cached_kb)?;
        writeln!(w, "SwapTotal:      {:8} kB", m.swap_total_kb)?;
        writeln!(w, "SwapFree:       {:8} kB", m.swap_free_kb)
    }

    fn render_cpuinfo<W: Write>(&self, w: &mut W) -> fmt::Result {
        let c = &self.cpuinfo;
        for cpu in 0..c.processor_count {
            writeln!(w, "processor\t: {cpu}")?;
            writeln!(w, "vendor_id\t: {}", c.vendor.as_str())?;
            writeln!(w, "model name\t: {}", c.model_name.as_str())?;
            writeln!(w, "cpu MHz\t\t: {}.000", c.mhz)?;
            writeln!(w, "cache size\t: {} KB", c.cache_size_kb)?;
            writeln!(w)?;
        }
        Ok(())
    }

    fn render_uptime<W: Write>(&self, w: &mut W) -> fmt::Result {
        let u = &self.uptime;
        writeln!(
            w,
            "{}.{:02} {}.{:02}",
            u.uptime_secs, u.uptime_centisecs, u.idle_secs, u.idle_centisecs
        )
    }

    fn render_stat<W: Write>(&self, w: &mut W) -> fmt::Result {
        let s = &self.stat;
        writeln!(
            w,
            "cpu  {} {} {} {} {} {} {} 0 0 0",
            s.user, s.nice, s.system, s.idle, s.iowait, s.irq, s.softirq
        )?;
        writeln!(w, "intr {}", s.intr)?;
        writeln!(w, "ctxt {}", s.ctxt)?;
        writeln!(w, "btime {}", s.btime)?;
        writeln!(w, "processes {}", s.processes)?;
        writeln!(w, "procs_running {}", s.procs_running)?;
        writeln!(w, "procs_blocked {}", s.procs_blocked)
    }

    fn render_maps<W: Write>(&self, w: &mut W) -> fmt::Result {
        for entry in self.maps.iter().take(self.map_count).flatten() {
            let r = if entry.perms.read { 'r' } else { '-' };
            let wr = if entry.perms.write { 'w' } else { '-' };
            let x = if entry.perms.exec { 'x' } else { '-' };
            let p = if entry.private { 'p' } else { 's' };
            if entry.label.is_empty() {
                writeln!(
                    w,
                    "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {}",
                    entry.start.0,
                    entry.end.0,
                    r,
                    wr,
                    x,
                    p,
                    entry.offset,
                    entry.dev_major,
                    entry.dev_minor,
                    entry.inode
                )?;
            } else {
                writeln!(
                    w,
                    "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {} {}",
                    entry.start.0,
                    entry.end.0,
                    r,
                    wr,
                    x,
                    p,
                    entry.offset,
                    entry.dev_major,
                    entry.dev_minor,
                    entry.inode,
                    entry.label.as_str()
                )?;
            }
        }
        Ok(())
    }

    fn render_mounts<W: Write>(&self, w: &mut W) -> fmt::Result {
        for entry in self.mounts.iter().take(self.mount_count).flatten() {
            writeln!(
                w,
                "{} {} {} {} {} {}",
                entry.source.as_str(),
                entry.target.as_str(),
                entry.fstype.as_str(),
                entry.options.as_str(),
                entry.dump,
                entry.pass
            )?;
        }
        Ok(())
    }

    fn render_self_status<W: Write>(&self, w: &mut W) -> fmt::Result {
        let s = &self.self_status;
        writeln!(w, "Name:\t{}", s.name.as_str())?;
        writeln!(w, "State:\t{} ({})", s.state.code(), s.state.label())?;
        writeln!(w, "Tgid:\t{}", s.tgid.0)?;
        writeln!(w, "Pid:\t{}", s.pid.0)?;
        writeln!(w, "PPid:\t{}", s.ppid.0)?;
        writeln!(w, "TracerPid:\t{}", s.tracer_pid.0)?;
        writeln!(
            w,
            "Uid:\t{}\t{}\t{}\t{}",
            s.uid.0, s.euid.0, s.euid.0, s.euid.0
        )?;
        writeln!(
            w,
            "Gid:\t{}\t{}\t{}\t{}",
            s.gid.0, s.egid.0, s.egid.0, s.egid.0
        )?;
        writeln!(w, "VmSize:\t{:8} kB", s.vm_size_kb)?;
        writeln!(w, "VmRSS:\t{:8} kB", s.vm_rss_kb)?;
        writeln!(w, "Threads:\t{}", s.threads)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_proc_file_from_path_roundtrip_and_bounds() {
        let buf: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Some(slice) = buf.get(..len)
            && let Ok(s) = str::from_utf8(slice)
        {
            let _ = ProcFile::from_path(s);
        }

        for file in ProcFile::ALL {
            kani::assert(
                ProcFile::from_path(file.path()) == Ok(file),
                "ProcFile::from_path must round-trip canonical paths",
            );
        }
    }

    #[kani::proof]
    fn proof_offset_writer_bounds_and_eof() {
        let procfs = Procfs::new();
        let offset: usize = kani::any();
        let out_len: usize = kani::any();
        kani::assume(offset <= 128);
        kani::assume(out_len <= 32);

        let mut out = [0u8; 32];
        let Some(dst) = out.get_mut(..out_len) else {
            return;
        };
        let Ok(total_len) = procfs.render_len(ProcFile::Uptime) else {
            kani::assert(false, "render_len must succeed for Uptime");
            return;
        };
        let Ok(n) = procfs.read_file(ProcFile::Uptime, offset, dst) else {
            kani::assert(false, "read_file must succeed for Uptime");
            return;
        };
        kani::assert(n <= out_len, "read_file must not exceed caller buffer");
        if offset >= total_len {
            kani::assert(n == 0, "offset at or past EOF must return 0 bytes");
        }
    }

    #[kani::proof]
    fn proof_uptime_snapshot_from_ticks_bounds() {
        let uptime: u64 = kani::any();
        let idle: u64 = kani::any();
        let snap = UptimeSnapshot::from_ticks(LogicalTick(uptime), LogicalTick(idle));
        kani::assert(
            snap.uptime_centisecs < 100,
            "uptime centisecs must be < 100",
        );
        kani::assert(snap.idle_centisecs < 100, "idle centisecs must be < 100");
        kani::assert(
            snap.uptime_secs == uptime / NANOS_PER_SEC,
            "uptime_secs must match integer seconds",
        );
        kani::assert(
            snap.idle_secs == idle / NANOS_PER_SEC,
            "idle_secs must match integer seconds",
        );
    }
}

#[cfg(test)]
mod kani_invariant_tests {
    use super::*;

    #[test]
    fn proc_file_from_path_roundtrip_and_unknown() {
        for file in ProcFile::ALL {
            assert_eq!(ProcFile::from_path(file.path()), Ok(file));
        }
        assert_eq!(ProcFile::from_path("/proc/version"), Ok(ProcFile::Version));
        assert_eq!(ProcFile::from_path("does_not_exist"), Err(Errno::Enoent));
    }

    #[test]
    fn offset_writer_bounds_and_eof_semantics() {
        let procfs = Procfs::new();
        let Ok(total_len) = procfs.render_len(ProcFile::Uptime) else {
            return;
        };
        let mut out = [0u8; 32];
        for offset in 0..=total_len.saturating_add(4) {
            for out_len in [0usize, 1, 4, 32] {
                if let Some(dst) = out.get_mut(..out_len)
                    && let Ok(n) = procfs.read_file(ProcFile::Uptime, offset, dst)
                {
                    assert!(n <= out_len);
                    if offset >= total_len || out_len == 0 {
                        assert_eq!(n, 0);
                    }
                }
            }
        }
    }

    #[test]
    fn uptime_snapshot_from_ticks_bounds() {
        for &(up, idle) in &[
            (0u64, 0u64),
            (1_234_567_890, 999_999_999),
            (u64::MAX, u64::MAX.saturating_sub(1)),
        ] {
            let snap = UptimeSnapshot::from_ticks(LogicalTick(up), LogicalTick(idle));
            assert!(snap.uptime_centisecs < 100);
            assert!(snap.idle_centisecs < 100);
            assert_eq!(snap.uptime_secs, up / NANOS_PER_SEC);
            assert_eq!(snap.idle_secs, idle / NANOS_PER_SEC);
        }
    }
}

#[cfg(test)]
mod vfs_adapter_tests {
    use super::*;

    #[test]
    fn vfs_stat_and_read_cover_all_core_views() -> Result<(), Errno> {
        let mut procfs = Procfs::new();
        procfs.set_cmdline("console=ttyS0 quiet")?;
        let mount = MountEntry::new("tmpfs", "/tmp", "tmpfs", "rw")?;
        procfs.add_mount(mount)?;
        let map = MapEntry::new(
            VirtAddr(0x0040_0000),
            VirtAddr(0x0040_1000),
            ProtFlags {
                read: true,
                write: false,
                exec: true,
            },
            true,
            0,
            "/bin/sh",
        )?;
        procfs.add_map(map)?;

        let mut seen_inos = [0u64; CORE_VIEWS.len()];
        for (idx, file) in CORE_VIEWS.into_iter().enumerate() {
            let st = procfs.vfs_stat(file)?;
            assert_eq!(st.mode, S_IFREG | 0o444);
            assert_eq!(st.nlink, 1);
            assert_eq!(st.rdev, 0);
            assert!(st.ino > 0);
            assert!(!seen_inos.contains(&st.ino));
            if let Some(slot) = seen_inos.get_mut(idx) {
                *slot = st.ino;
            }

            let expected_len = procfs.render_len(file)?;
            assert_eq!(st.size, u64::try_from(expected_len).unwrap_or(0));
            let (_, n) = procfs.vfs_read(file, 0, 256)?;
            assert_eq!(n, expected_len.min(256));
            assert_eq!(procfs.vfs_read_path(file.path(), expected_len, 16)?.1, 0);
        }
        assert_eq!(procfs.vfs_stat_path("/proc/missing"), Err(Errno::Enoent));
        Ok(())
    }

    #[test]
    fn export_core_views_materializes_into_vfs_idempotently() -> Result<(), Errno> {
        let mut procfs = Procfs::new();
        procfs.set_cmdline("root=/dev/ram0")?;
        let mount = MountEntry::new("proc", "/proc", "proc", "rw,nosuid")?;
        procfs.add_mount(mount)?;

        let mut vfs = VfsState::new();
        let created = procfs.export_core_views(&mut vfs)?;
        assert_eq!(created, CORE_VIEWS.len());
        // Second export skips existing inodes cleanly.
        assert_eq!(procfs.export_core_views(&mut vfs)?, 0);

        let table = vfs.create_fd_table()?;
        let fd = vfs.sys_openat(
            table,
            b"/proc/cmdline",
            ferrux_abi::OpenFlags {
                readable: true,
                writable: false,
                create: false,
                truncate: false,
                append: false,
            },
        )?;
        let (buf, n) = vfs.sys_read(table, fd, 64)?;
        assert_eq!(buf.get(..n), Some(b"root=/dev/ram0\n".as_slice()));
        assert_eq!(vfs.verify_invariants(), Ok(()));
        Ok(())
    }
}
