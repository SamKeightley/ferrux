//! Deterministic Ring-A `/sys` virtual hierarchy generator for Ferrux.
//!
//! Renders standard Linux sysfs files and directory listings into caller-provided
//! byte buffers with exact offset/EOF semantics, zero heap allocation, `#![no_std]`,
//! and `#![forbid(unsafe_code)]`.
//!
//! Standard paths supported:
//! - `kernel/ostype` (`Linux`)
//! - `kernel/osrelease` (`7.4.0-ferrux`)
//! - `kernel/hostname` (`ferrux`)
//! - `devices/system/cpu/online` (`0` or `0-N`)
//! - `devices/system/cpu/possible` (`0` or `0-N`)
//! - `class/net` (directory listing)
//! - `block` (directory listing)
//! - `fs/cgroup` (directory listing)

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};
use core::str;
use ferrux_types::{DeterministicHasher, Errno};

pub mod kernfs;
pub use kernfs::*;

/// Default kernel OS type emitted by `/sys/kernel/ostype`.
pub const DEFAULT_OSTYPE: &str = "Linux";

/// Default kernel release string emitted by `/sys/kernel/osrelease`.
pub const DEFAULT_OSRELEASE: &str = "7.4.0-ferrux";

/// Default system hostname emitted by `/sys/kernel/hostname`.
pub const DEFAULT_HOSTNAME: &str = "ferrux";

/// Maximum byte length of a hostname or sysfs text attribute.
pub const MAX_ATTR_LEN: usize = 64;

/// Maximum byte length of a sysfs directory entry name.
pub const MAX_NAME_LEN: usize = 32;

/// Maximum number of entries in `/sys/class/net`.
pub const MAX_NET_DEVICES: usize = 16;

/// Maximum number of entries in `/sys/block`.
pub const MAX_BLOCK_DEVICES: usize = 16;

/// Maximum number of entries in `/sys/fs/cgroup`.
pub const MAX_CGROUPS: usize = 16;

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
    /// Creates an empty fixed-capacity text buffer.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    /// Copies UTF-8 text into a fixed-capacity buffer.
    ///
    /// Rejects strings longer than `N` or containing NUL bytes with [`Errno::Einval`].
    pub fn try_from_str(s: &str) -> Result<Self, Errno> {
        let mut out = Self::empty();
        out.set(s)?;
        Ok(out)
    }

    /// Replaces the stored UTF-8 text.
    ///
    /// Rejects strings longer than `N` or containing NUL bytes with [`Errno::Einval`].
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

/// Validates a sysfs entry name (non-empty, fits in [`MAX_NAME_LEN`], no `/`, no NUL,
/// not `.` or `..`).
fn validate_entry_name(name: &str) -> Result<FixedText<MAX_NAME_LEN>, Errno> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(Errno::Einval);
    }
    FixedText::try_from_str(name)
}

/// Normalizes a sysfs path by stripping `/sys/` or `/` prefix and trailing `/` bytes.
fn normalize_path(path: &str) -> &str {
    if path == "/sys" || path == "/sys/" || path == "/" {
        return "";
    }
    let stripped = path
        .strip_prefix("/sys/")
        .or_else(|| path.strip_prefix('/'))
        .unwrap_or(path);
    stripped.trim_end_matches('/')
}

/// Fixed-capacity ordered list of unique sysfs directory entry names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EntryList<const CAP: usize> {
    entries: [Option<FixedText<MAX_NAME_LEN>>; CAP],
    count: usize,
}

impl<const CAP: usize> EntryList<CAP> {
    const fn empty() -> Self {
        Self {
            entries: [const { None }; CAP],
            count: 0,
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.entries
            .iter()
            .take(self.count)
            .flatten()
            .any(|e| e.as_str() == name)
    }

    fn push(&mut self, name: &str) -> Result<(), Errno> {
        let entry = validate_entry_name(name)?;
        if self.contains(entry.as_str()) {
            return Err(Errno::Eexist);
        }
        let slot = self.entries.get_mut(self.count).ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    fn clear(&mut self) {
        self.entries = [const { None }; CAP];
        self.count = 0;
    }

    const fn len(&self) -> usize {
        self.count
    }

    fn write_lines<W: Write>(&self, w: &mut W) -> fmt::Result {
        for entry in self.entries.iter().take(self.count).flatten() {
            writeln!(w, "{}", entry.as_str())?;
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        let count_u32 = u32::try_from(self.count).unwrap_or(u32::MAX);
        hasher.write_u32(count_u32);
        for entry in self.entries.iter().take(self.count).flatten() {
            entry.hash_into(hasher);
        }
    }
}

/// Virtual attribute files served by [`Sysfs`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SysFile {
    KernelOstype,
    KernelOsrelease,
    KernelHostname,
    CpuOnline,
    CpuPossible,
}

impl SysFile {
    /// All standard virtual files exposed by [`Sysfs`].
    pub const ALL: [SysFile; 5] = [
        Self::KernelOstype,
        Self::KernelOsrelease,
        Self::KernelHostname,
        Self::CpuOnline,
        Self::CpuPossible,
    ];

    /// Resolves a sysfs file path (with or without a leading `/sys/` or `/` prefix).
    pub fn from_path(path: &str) -> Result<Self, Errno> {
        match SysNode::from_path(path)? {
            SysNode::File(f) => Ok(f),
            SysNode::Dir(_) => Err(Errno::Eisdir),
        }
    }

    /// Returns the canonical path relative to `/sys/`.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::KernelOstype => "kernel/ostype",
            Self::KernelOsrelease => "kernel/osrelease",
            Self::KernelHostname => "kernel/hostname",
            Self::CpuOnline => "devices/system/cpu/online",
            Self::CpuPossible => "devices/system/cpu/possible",
        }
    }
}

/// Virtual directories in the [`Sysfs`] hierarchy.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SysDir {
    Root,
    Kernel,
    Devices,
    DevicesSystem,
    DevicesSystemCpu,
    Class,
    ClassNet,
    Block,
    Fs,
    FsCgroup,
}

impl SysDir {
    /// All virtual directories in the [`Sysfs`] hierarchy.
    pub const ALL: [SysDir; 10] = [
        Self::Root,
        Self::Kernel,
        Self::Devices,
        Self::DevicesSystem,
        Self::DevicesSystemCpu,
        Self::Class,
        Self::ClassNet,
        Self::Block,
        Self::Fs,
        Self::FsCgroup,
    ];

    /// Resolves a sysfs directory path (with or without a leading `/sys/` or `/` prefix).
    pub fn from_path(path: &str) -> Result<Self, Errno> {
        match SysNode::from_path(path)? {
            SysNode::Dir(d) => Ok(d),
            SysNode::File(_) => Err(Errno::Enotdir),
        }
    }

    /// Returns the canonical path relative to `/sys/`.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Root => "",
            Self::Kernel => "kernel",
            Self::Devices => "devices",
            Self::DevicesSystem => "devices/system",
            Self::DevicesSystemCpu => "devices/system/cpu",
            Self::Class => "class",
            Self::ClassNet => "class/net",
            Self::Block => "block",
            Self::Fs => "fs",
            Self::FsCgroup => "fs/cgroup",
        }
    }
}

/// Resolved node in the [`Sysfs`] hierarchy.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum SysNode {
    File(SysFile),
    Dir(SysDir),
}

impl SysNode {
    /// Resolves a sysfs path (with or without a leading `/sys/` or `/` prefix and optional
    /// trailing `/`).
    pub fn from_path(path: &str) -> Result<Self, Errno> {
        match normalize_path(path) {
            "" => Ok(Self::Dir(SysDir::Root)),
            "kernel" => Ok(Self::Dir(SysDir::Kernel)),
            "kernel/ostype" => Ok(Self::File(SysFile::KernelOstype)),
            "kernel/osrelease" => Ok(Self::File(SysFile::KernelOsrelease)),
            "kernel/hostname" => Ok(Self::File(SysFile::KernelHostname)),
            "devices" => Ok(Self::Dir(SysDir::Devices)),
            "devices/system" => Ok(Self::Dir(SysDir::DevicesSystem)),
            "devices/system/cpu" => Ok(Self::Dir(SysDir::DevicesSystemCpu)),
            "devices/system/cpu/online" => Ok(Self::File(SysFile::CpuOnline)),
            "devices/system/cpu/possible" => Ok(Self::File(SysFile::CpuPossible)),
            "class" => Ok(Self::Dir(SysDir::Class)),
            "class/net" => Ok(Self::Dir(SysDir::ClassNet)),
            "block" => Ok(Self::Dir(SysDir::Block)),
            "fs" => Ok(Self::Dir(SysDir::Fs)),
            "fs/cgroup" => Ok(Self::Dir(SysDir::FsCgroup)),
            _ => Err(Errno::Enoent),
        }
    }
}

/// Streaming `core::fmt::Write` adapter that skips `offset` bytes and copies up to
/// `out.len()` bytes into the caller-provided buffer.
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

/// Counter-only `core::fmt::Write` adapter for exact byte-length calculation.
struct CountingWriter {
    len: usize,
}

impl Write for CountingWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.len = self.len.saturating_add(s.len());
        Ok(())
    }
}

/// Writes a Linux CPU range list (`0\n` for 1 CPU, `0-{n-1}\n` for `n > 1`).
fn write_cpu_range<W: Write>(count: u32, w: &mut W) -> fmt::Result {
    if count <= 1 {
        w.write_str("0\n")
    } else {
        writeln!(w, "0-{}", count.saturating_sub(1))
    }
}

/// Deterministic `/sys` virtual hierarchy generator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sysfs {
    ostype: FixedText<MAX_ATTR_LEN>,
    osrelease: FixedText<MAX_ATTR_LEN>,
    hostname: FixedText<MAX_ATTR_LEN>,
    cpu_online: u32,
    cpu_possible: u32,
    net_devices: EntryList<MAX_NET_DEVICES>,
    block_devices: EntryList<MAX_BLOCK_DEVICES>,
    cgroups: EntryList<MAX_CGROUPS>,
}

impl Default for Sysfs {
    fn default() -> Self {
        Self::new()
    }
}

impl Sysfs {
    /// Creates a new deterministic `/sys` generator initialized with `Linux`,
    /// `7.4.0-ferrux`, hostname `ferrux`, 1 online/possible CPU, and loopback `lo`.
    #[must_use]
    pub fn new() -> Self {
        let mut ostype = FixedText::empty();
        let _ = ostype.set(DEFAULT_OSTYPE);
        let mut osrelease = FixedText::empty();
        let _ = osrelease.set(DEFAULT_OSRELEASE);
        let mut hostname = FixedText::empty();
        let _ = hostname.set(DEFAULT_HOSTNAME);
        let mut net_devices = EntryList::empty();
        let _ = net_devices.push("lo");
        Self {
            ostype,
            osrelease,
            hostname,
            cpu_online: 1,
            cpu_possible: 1,
            net_devices,
            block_devices: EntryList::empty(),
            cgroups: EntryList::empty(),
        }
    }

    /// Sets the OS type string emitted by `/sys/kernel/ostype`.
    pub fn set_ostype(&mut self, ostype: &str) -> Result<(), Errno> {
        self.ostype.set(ostype)
    }

    /// Sets the kernel release string emitted by `/sys/kernel/osrelease`.
    pub fn set_osrelease(&mut self, osrelease: &str) -> Result<(), Errno> {
        self.osrelease.set(osrelease)
    }

    /// Sets the hostname emitted by `/sys/kernel/hostname`.
    pub fn set_hostname(&mut self, hostname: &str) -> Result<(), Errno> {
        self.hostname.set(hostname)
    }

    /// Sets online and possible CPU counts.
    ///
    /// Returns [`Errno::Einval`] if either count is zero or `online > possible`.
    pub fn set_cpu_counts(&mut self, online: u32, possible: u32) -> Result<(), Errno> {
        if online == 0 || possible == 0 || online > possible {
            return Err(Errno::Einval);
        }
        self.cpu_online = online;
        self.cpu_possible = possible;
        Ok(())
    }

    /// Adds a network interface name to `/sys/class/net`.
    pub fn add_net_device(&mut self, name: &str) -> Result<(), Errno> {
        self.net_devices.push(name)
    }

    /// Clears all entries in `/sys/class/net`.
    pub fn clear_net_devices(&mut self) {
        self.net_devices.clear();
    }

    /// Adds a block device name to `/sys/block`.
    pub fn add_block_device(&mut self, name: &str) -> Result<(), Errno> {
        self.block_devices.push(name)
    }

    /// Clears all entries in `/sys/block`.
    pub fn clear_block_devices(&mut self) {
        self.block_devices.clear();
    }

    /// Adds a cgroup entry name to `/sys/fs/cgroup`.
    pub fn add_cgroup(&mut self, name: &str) -> Result<(), Errno> {
        self.cgroups.push(name)
    }

    /// Clears all entries in `/sys/fs/cgroup`.
    pub fn clear_cgroups(&mut self) {
        self.cgroups.clear();
    }

    /// Returns the number of entries in `/sys/class/net`.
    #[must_use]
    pub const fn net_device_count(&self) -> usize {
        self.net_devices.len()
    }

    /// Returns the number of entries in `/sys/block`.
    #[must_use]
    pub const fn block_device_count(&self) -> usize {
        self.block_devices.len()
    }

    /// Returns the number of entries in `/sys/fs/cgroup`.
    #[must_use]
    pub const fn cgroup_count(&self) -> usize {
        self.cgroups.len()
    }

    /// Resolves `path` to a [`SysNode`] (file or directory).
    pub fn lookup(&self, path: &str) -> Result<SysNode, Errno> {
        SysNode::from_path(path)
    }

    /// Computes the exact rendered byte length of a virtual file.
    pub fn file_len(&self, file: SysFile) -> Result<usize, Errno> {
        let mut counter = CountingWriter { len: 0 };
        self.render_file_to(file, &mut counter)
            .map_err(|_| Errno::Eio)?;
        Ok(counter.len)
    }

    /// Computes the exact rendered byte length of a virtual directory listing.
    pub fn dir_len(&self, dir: SysDir) -> Result<usize, Errno> {
        let mut counter = CountingWriter { len: 0 };
        self.render_dir_to(dir, &mut counter)
            .map_err(|_| Errno::Eio)?;
        Ok(counter.len)
    }

    /// Reads `file` starting at byte `offset` into `out`, returning the bytes copied.
    ///
    /// Clamps `offset` at EOF and returns `Ok(0)` when `offset >= file_len` or `out` is empty.
    pub fn read_file(&self, file: SysFile, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut writer = OffsetWriter::new(out, offset);
        self.render_file_to(file, &mut writer)
            .map_err(|_| Errno::Eio)?;
        Ok(writer.written)
    }

    /// Resolves `path` as a file and reads from `offset` into `out`.
    ///
    /// Returns [`Errno::Eisdir`] for directories and [`Errno::Enoent`] for unknown paths.
    pub fn read_path(&self, path: &str, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let file = SysFile::from_path(path)?;
        self.read_file(file, offset, out)
    }

    /// Renders newline-separated entries for `dir` starting at byte `offset` into `out`.
    ///
    /// Clamps `offset` at EOF and returns `Ok(0)` when `offset >= dir_len` or `out` is empty.
    pub fn list_dir(&self, dir: SysDir, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut writer = OffsetWriter::new(out, offset);
        self.render_dir_to(dir, &mut writer)
            .map_err(|_| Errno::Eio)?;
        Ok(writer.written)
    }

    /// Resolves `path` as a directory and writes its newline-separated listing from `offset`
    /// into `out`.
    ///
    /// Returns [`Errno::Enotdir`] for files and [`Errno::Enoent`] for unknown paths.
    pub fn list_path(&self, path: &str, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let dir = SysDir::from_path(path)?;
        self.list_dir(dir, offset, out)
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the entire sysfs state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.ostype.hash_into(&mut hasher);
        self.osrelease.hash_into(&mut hasher);
        self.hostname.hash_into(&mut hasher);
        hasher.write_u32(self.cpu_online);
        hasher.write_u32(self.cpu_possible);
        self.net_devices.hash_into(&mut hasher);
        self.block_devices.hash_into(&mut hasher);
        self.cgroups.hash_into(&mut hasher);
        hasher.finish()
    }

    fn render_file_to<W: Write>(&self, file: SysFile, w: &mut W) -> fmt::Result {
        match file {
            SysFile::KernelOstype => writeln!(w, "{}", self.ostype.as_str()),
            SysFile::KernelOsrelease => writeln!(w, "{}", self.osrelease.as_str()),
            SysFile::KernelHostname => writeln!(w, "{}", self.hostname.as_str()),
            SysFile::CpuOnline => write_cpu_range(self.cpu_online, w),
            SysFile::CpuPossible => write_cpu_range(self.cpu_possible, w),
        }
    }

    fn render_dir_to<W: Write>(&self, dir: SysDir, w: &mut W) -> fmt::Result {
        match dir {
            SysDir::Root => w.write_str("block\nclass\ndevices\nfs\nkernel\n"),
            SysDir::Kernel => w.write_str("hostname\nosrelease\nostype\n"),
            SysDir::Devices => w.write_str("system\n"),
            SysDir::DevicesSystem => w.write_str("cpu\n"),
            SysDir::DevicesSystemCpu => w.write_str("online\npossible\n"),
            SysDir::Class => w.write_str("net\n"),
            SysDir::ClassNet => self.net_devices.write_lines(w),
            SysDir::Block => self.block_devices.write_lines(w),
            SysDir::Fs => w.write_str("cgroup\n"),
            SysDir::FsCgroup => self.cgroups.write_lines(w),
        }
    }
}
