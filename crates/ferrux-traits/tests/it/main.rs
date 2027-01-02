// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_traits::{
    BlockDevice, CharDevice, ConsoleDevice, EntropySource, FileSystem, ReadinessProvider,
    ReadinessSource, SwapAllocator, VfsNodeKind, VfsStat,
};
use ferrux_types::{DevId, Errno, Fd, Gid, PollFlags, Uid};

struct MockChar {
    written: usize,
}

impl CharDevice for MockChar {
    fn dev_id(&self) -> DevId {
        DevId::makedev(5, 1)
    }
    fn read(&mut self, _dst: &mut [u8]) -> Result<usize, Errno> {
        Ok(0)
    }
    fn write(&mut self, src: &[u8]) -> Result<usize, Errno> {
        self.written = self.written.saturating_add(src.len());
        Ok(src.len())
    }
    fn poll_readiness(&self) -> PollFlags {
        PollFlags::POLLOUT
    }
}

impl ConsoleDevice for MockChar {
    fn write_console(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        self.write(bytes)
    }
    fn flush_console(&mut self) -> Result<(), Errno> {
        Ok(())
    }
}

impl ReadinessSource for MockChar {
    fn poll_readiness(&self) -> PollFlags {
        PollFlags::POLLOUT
    }
}

struct MockProvider;
impl ReadinessProvider for MockProvider {
    fn poll_fd_readiness(&self, fd: Fd) -> PollFlags {
        if fd.0 == 1 {
            PollFlags::POLLOUT
        } else {
            PollFlags::empty()
        }
    }
}

struct MockBlock;
impl BlockDevice for MockBlock {
    fn sector_size(&self) -> u32 {
        512
    }
    fn capacity_sectors(&self) -> u64 {
        16
    }
    fn read_sectors(&mut self, start_sector: u64, dst: &mut [u8]) -> Result<usize, Errno> {
        if start_sector >= 16 {
            return Err(Errno::Einval);
        }
        dst.fill(0);
        Ok(dst.len())
    }
    fn write_sectors(&mut self, start_sector: u64, src: &[u8]) -> Result<usize, Errno> {
        if start_sector >= 16 {
            return Err(Errno::Einval);
        }
        Ok(src.len())
    }
    fn flush(&mut self) -> Result<(), Errno> {
        Ok(())
    }
}

struct MockFs;
impl FileSystem for MockFs {
    fn fs_type(&self) -> &'static str {
        "mockfs"
    }
    fn stat(&self, rel_path: &str) -> Result<VfsStat, Errno> {
        if rel_path == "/" {
            Ok(VfsStat {
                ino: 1,
                kind: VfsNodeKind::Directory,
                mode: 0o755,
                nlink: 2,
                uid: Uid(0),
                gid: Gid(0),
                size: 0,
                rdev: DevId(0),
            })
        } else {
            Err(Errno::Enoent)
        }
    }
    fn read(&self, _rel_path: &str, _offset: u64, _dst: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::Eisdir)
    }
    fn readdir(
        &self,
        _rel_path: &str,
        sink: &mut dyn FnMut(&str, VfsNodeKind, u64) -> bool,
    ) -> Result<(), Errno> {
        let _ = sink(".", VfsNodeKind::Directory, 1);
        Ok(())
    }
}

struct MockSwap(u16);
impl SwapAllocator for MockSwap {
    fn alloc_slot(&mut self) -> Result<u64, Errno> {
        self.0 = 1;
        Ok(1)
    }
    fn retain_slot(&mut self, _slot: u64) -> Result<u16, Errno> {
        self.0 = self.0.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(self.0)
    }
    fn release_slot(&mut self, _slot: u64) -> Result<u16, Errno> {
        self.0 = self.0.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(self.0)
    }
    fn refcount(&self, _slot: u64) -> Result<u16, Errno> {
        Ok(self.0)
    }
}

struct MockRng;
impl EntropySource for MockRng {
    fn fill_entropy(&mut self, dst: &mut [u8]) -> Result<(), Errno> {
        dst.fill(0xA5);
        Ok(())
    }
}

#[test]
fn trait_contracts_work_with_mocks() -> Result<(), Errno> {
    let mut ch = MockChar { written: 0 };
    assert_eq!(ch.write_console(b"hi")?, 2);
    ch.flush_console()?;
    assert_eq!(ReadinessSource::poll_readiness(&ch), PollFlags::POLLOUT);
    assert_eq!(MockProvider.poll_fd_readiness(Fd(1)), PollFlags::POLLOUT);

    let mut blk = MockBlock;
    let mut buf = [1u8; 512];
    assert_eq!(blk.read_sectors(0, &mut buf)?, 512);
    assert_eq!(blk.read_sectors(16, &mut buf), Err(Errno::Einval));

    let mut fs = MockFs;
    assert_eq!(fs.stat("/")?.ino, 1);
    assert_eq!(fs.write("/", 0, b"x"), Err(Errno::Erofs));

    let mut swap = MockSwap(0);
    let slot = swap.alloc_slot()?;
    assert_eq!(swap.retain_slot(slot)?, 2);
    assert_eq!(swap.release_slot(slot)?, 1);

    let mut rng = MockRng;
    let mut ent = [0u8; 8];
    rng.fill_entropy(&mut ent)?;
    assert_eq!(ent, [0xA5; 8]);
    Ok(())
}
