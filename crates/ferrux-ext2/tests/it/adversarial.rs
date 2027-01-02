// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_ext2::{
    BlockGroupDesc, DirEntryIter, EXT2_BLOCK_GROUP_DESC_SIZE, EXT2_DYNAMIC_REV,
    EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR, EXT2_FT_REG_FILE, EXT2_IND_BLOCK, EXT2_ROOT_INO,
    EXT2_SUPER_MAGIC, EXT2_SUPERBLOCK_OFFSET, EXT2_VALID_FS, Ext2Fs, Inode, S_IFDIR, S_IFREG,
    Superblock,
};

const CASES: usize = 500;

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let val = self.next_u64();
        let b = u64::try_from(bound).unwrap_or(u64::MAX);
        let rem = val.checked_rem(b).unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    if let Some(end) = off.checked_add(2)
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    if let Some(end) = off.checked_add(4)
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len())
        && let Some(dst) = buf.get_mut(off..end)
    {
        dst.copy_from_slice(src);
    }
}

fn put_byte(buf: &mut [u8], off: usize, val: u8) {
    if let Some(slot) = buf.get_mut(off) {
        *slot = val;
    }
}

fn build_compact_ext2_image() -> Vec<u8> {
    let block_size = 1024usize;
    let total_blocks = 16u32;
    let mut img = vec![0u8; 16usize.saturating_mul(block_size)];

    // Superblock at block 1 (offset 1024)
    let sb_off = EXT2_SUPERBLOCK_OFFSET;
    put_u32(&mut img, sb_off, 16); // inodes_count
    put_u32(&mut img, sb_off.saturating_add(4), total_blocks);
    put_u32(&mut img, sb_off.saturating_add(8), 1);
    put_u32(&mut img, sb_off.saturating_add(12), 4);
    put_u32(&mut img, sb_off.saturating_add(16), 12);
    put_u32(&mut img, sb_off.saturating_add(20), 1); // first_data_block
    put_u32(&mut img, sb_off.saturating_add(24), 0); // log_block_size = 0 (1 KiB)
    put_u32(&mut img, sb_off.saturating_add(28), 0);
    put_u32(&mut img, sb_off.saturating_add(32), 15); // blocks_per_group
    put_u32(&mut img, sb_off.saturating_add(36), 15);
    put_u32(&mut img, sb_off.saturating_add(40), 16); // inodes_per_group
    put_u16(&mut img, sb_off.saturating_add(56), EXT2_SUPER_MAGIC);
    put_u16(&mut img, sb_off.saturating_add(58), EXT2_VALID_FS);
    put_u32(&mut img, sb_off.saturating_add(76), EXT2_DYNAMIC_REV);
    put_u32(&mut img, sb_off.saturating_add(84), 11);
    put_u16(&mut img, sb_off.saturating_add(88), 256); // inode_size
    put_u32(
        &mut img,
        sb_off.saturating_add(96),
        EXT2_FEATURE_INCOMPAT_FILETYPE,
    );

    // BGDT at block 2
    let bgdt_off = 2usize.saturating_mul(block_size);
    put_u32(&mut img, bgdt_off, 3); // block_bitmap
    put_u32(&mut img, bgdt_off.saturating_add(4), 4); // inode_bitmap
    put_u32(&mut img, bgdt_off.saturating_add(8), 5); // inode_table (blocks 5..=8)

    // Root inode (#2 -> index 1)
    let itab_off = 5usize.saturating_mul(block_size);
    let root_off = itab_off.saturating_add(256);
    put_u16(&mut img, root_off, S_IFDIR | 0o755);
    put_u32(&mut img, root_off.saturating_add(4), 1024);
    put_u16(&mut img, root_off.saturating_add(26), 2);
    put_u32(&mut img, root_off.saturating_add(40), 9); // dir data block 9

    // Root directory block at block 9
    let dir_off = 9usize.saturating_mul(block_size);
    put_u32(&mut img, dir_off, EXT2_ROOT_INO);
    put_u16(&mut img, dir_off.saturating_add(4), 12);
    put_byte(&mut img, dir_off.saturating_add(6), 1);
    put_byte(&mut img, dir_off.saturating_add(7), EXT2_FT_DIR);
    put_bytes(&mut img, dir_off.saturating_add(8), b".");

    let e2 = dir_off.saturating_add(12);
    put_u32(&mut img, e2, EXT2_ROOT_INO);
    put_u16(&mut img, e2.saturating_add(4), 12);
    put_byte(&mut img, e2.saturating_add(6), 2);
    put_byte(&mut img, e2.saturating_add(7), EXT2_FT_DIR);
    put_bytes(&mut img, e2.saturating_add(8), b"..");

    let e3 = dir_off.saturating_add(24);
    put_u32(&mut img, e3, 11);
    put_u16(&mut img, e3.saturating_add(4), 1000);
    put_byte(&mut img, e3.saturating_add(6), 9);
    put_byte(&mut img, e3.saturating_add(7), EXT2_FT_REG_FILE);
    put_bytes(&mut img, e3.saturating_add(8), b"hello.txt");

    // Inode 11 (`hello.txt`) -> index 10
    let hello_off = itab_off.saturating_add(10usize.saturating_mul(256));
    put_u16(&mut img, hello_off, S_IFREG | 0o644);
    put_u32(&mut img, hello_off.saturating_add(4), 2048);
    put_u32(&mut img, hello_off.saturating_add(40), 10); // direct[0]
    put_u32(
        &mut img,
        hello_off.saturating_add(40usize.saturating_add(EXT2_IND_BLOCK.saturating_mul(4))),
        11,
    ); // indirect block 11
    put_bytes(&mut img, 10usize.saturating_mul(block_size), b"ferrux-ext2");
    put_u32(&mut img, 11usize.saturating_mul(block_size), 12);
    put_bytes(&mut img, 12usize.saturating_mul(block_size), b"indirect");

    img
}

#[test]
fn adversarial_ext2_images_never_panic_on_mount_read_inode_or_lookup() {
    let base = build_compact_ext2_image();
    assert!(Ext2Fs::mount(&base).is_ok());

    let mut rng = XorShift64::new(0xE2F5_0000_0000_4B02);
    let mut read_buf = [0u8; 256];

    for case in 0..CASES {
        let mut img = if (case & 15) == 15 {
            // Pure random blob.
            let len = rng.next_usize(4096);
            let mut v = Vec::with_capacity(len);
            for _ in 0..len {
                v.push(rng.next_byte());
            }
            v
        } else {
            let mut v = base.clone();
            match case & 7 {
                0 | 1 => {
                    // Mutate superblock region (1024..2048).
                    let flips = rng.next_usize(8).saturating_add(1);
                    for _ in 0..flips {
                        let off = EXT2_SUPERBLOCK_OFFSET.saturating_add(rng.next_usize(256));
                        put_byte(&mut v, off, rng.next_byte());
                    }
                }
                2 => {
                    // Mutate BGDT (block 2).
                    let flips = rng.next_usize(8).saturating_add(1);
                    for _ in 0..flips {
                        let off =
                            2048usize.saturating_add(rng.next_usize(EXT2_BLOCK_GROUP_DESC_SIZE));
                        put_byte(&mut v, off, rng.next_byte());
                    }
                }
                3 | 4 => {
                    // Mutate inode table (blocks 5..=8).
                    let flips = rng.next_usize(16).saturating_add(1);
                    for _ in 0..flips {
                        let off = 5120usize.saturating_add(rng.next_usize(4096));
                        put_byte(&mut v, off, rng.next_byte());
                    }
                }
                5 => {
                    // Mutate root directory block (block 9) and indirect pointer block (block 11).
                    let flips = rng.next_usize(16).saturating_add(1);
                    for _ in 0..flips {
                        let off = 9216usize.saturating_add(rng.next_usize(3072));
                        put_byte(&mut v, off, rng.next_byte());
                    }
                }
                6 => {
                    // Truncate image at arbitrary offset.
                    let new_len = rng.next_usize(v.len());
                    v.truncate(new_len);
                }
                _ => {
                    // Scatter boundary bytes across whole image.
                    let flips = rng.next_usize(24).saturating_add(1);
                    for _ in 0..flips {
                        let off = rng.next_usize(v.len());
                        let b = match rng.next_u64() & 3 {
                            0 => 0x00,
                            1 => 0xFF,
                            2 => 0x80,
                            _ => rng.next_byte(),
                        };
                        put_byte(&mut v, off, b);
                    }
                }
            }
            v
        };

        // Also fuzz low-level parsers directly on mutated slices.
        let _ = Superblock::parse(&img);
        let _ = BlockGroupDesc::parse(&img);
        let _ = Inode::parse(&img, 128);
        let _ = Inode::parse(&img, 256);
        let dir_slice = img.get(..img.len().min(1024)).unwrap_or(&[]);
        for item in DirEntryIter::new(dir_slice, (case & 1) == 0).take(256) {
            if item.is_err() {
                break;
            }
        }

        if let Ok(fs) = Ext2Fs::mount(&img) {
            let _ = fs.block_group_desc(0);
            let _ = fs.state_fingerprint();

            if let Ok(root) = fs.read_inode(EXT2_ROOT_INO) {
                let _ = fs.lookup_in_dir(&root, b"hello.txt");
                let _ = fs.lookup_in_dir(&root, b".");
                let _ = fs.lookup_in_dir(&root, b"missing");
                if let Ok(iter) = fs.dir_entries(&root, 0) {
                    for entry in iter.take(256) {
                        if entry.is_err() {
                            break;
                        }
                    }
                }
            }

            if let Ok(ino11) = fs.read_inode(11) {
                let _ = fs.resolve_block(&ino11, 0);
                let _ = fs.resolve_block(&ino11, 12);
                let _ = fs.resolve_block(&ino11, u32::MAX);
                let _ = fs.read_file_data(&ino11, 0, &mut read_buf);
            }

            let _ = fs.resolve_path("/hello.txt");
            let _ = fs.resolve_path("/./../hello.txt");
            let _ = fs.lookup_stat("/hello.txt");
            let _ = fs.read_path("/hello.txt", 0, &mut read_buf);
        }

        img.clear();
    }
}
