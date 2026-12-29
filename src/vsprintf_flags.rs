// SPDX-License-Identifier: GPL-2.0-only
//! `%pGp`, `%pGv`, and `%pGg` flag conversions for kernel `vsnprintf`.
//!
//! Page-flag layout matches a 64-bit MMU kernel with idle flags and
//! memory-failure bits, `ZONES_WIDTH = 3`, and no section, node,
//! last-cpupid, or KASAN tag fields.

use super::{PrintfArg, Spec, Writer, is_err_or_null, spec_without_width, write_str};

const NR_PAGEFLAGS: u32 = 24;
const PAGEFLAGS_MASK: u64 = (1u64 << NR_PAGEFLAGS) - 1;
const ZONES_WIDTH: u32 = 3;
const ZONES_PGSHIFT: u32 = 64 - ZONES_WIDTH;
const ZONES_MASK: u64 = (1u64 << ZONES_WIDTH) - 1;

const PG_UPTODATE: u32 = 3;
const PG_DIRTY: u32 = 4;
const PG_LRU: u32 = 5;
const PG_ACTIVE: u32 = 8;
const PG_SWAPBACKED: u32 = 17;

struct FlagName {
    mask: u64,
    name: &'static [u8],
}

const PAGEFLAG_NAMES: &[FlagName] = &[
    FlagName {
        mask: 1 << 0,
        name: b"locked",
    },
    FlagName {
        mask: 1 << 7,
        name: b"waiters",
    },
    FlagName {
        mask: 1 << 2,
        name: b"referenced",
    },
    FlagName {
        mask: 1 << PG_UPTODATE,
        name: b"uptodate",
    },
    FlagName {
        mask: 1 << PG_DIRTY,
        name: b"dirty",
    },
    FlagName {
        mask: 1 << PG_LRU,
        name: b"lru",
    },
    FlagName {
        mask: 1 << PG_ACTIVE,
        name: b"active",
    },
    FlagName {
        mask: 1 << 9,
        name: b"workingset",
    },
    FlagName {
        mask: 1 << 10,
        name: b"owner_priv_1",
    },
    FlagName {
        mask: 1 << 11,
        name: b"owner_2",
    },
    FlagName {
        mask: 1 << 12,
        name: b"arch_1",
    },
    FlagName {
        mask: 1 << 13,
        name: b"reserved",
    },
    FlagName {
        mask: 1 << 14,
        name: b"folio",
    },
    FlagName {
        mask: 1 << 15,
        name: b"private_2",
    },
    FlagName {
        mask: 1 << 1,
        name: b"writeback",
    },
    FlagName {
        mask: 1 << 6,
        name: b"head",
    },
    FlagName {
        mask: 1 << 16,
        name: b"reclaim",
    },
    FlagName {
        mask: 1 << PG_SWAPBACKED,
        name: b"swapbacked",
    },
    FlagName {
        mask: 1 << 18,
        name: b"unevictable",
    },
    FlagName {
        mask: 1 << 19,
        name: b"dropbehind",
    },
    FlagName {
        mask: 1 << 20,
        name: b"mlocked",
    },
    FlagName {
        mask: 1 << 21,
        name: b"hwpoison",
    },
    FlagName {
        mask: 1 << 22,
        name: b"young",
    },
    FlagName {
        mask: 1 << 23,
        name: b"idle",
    },
];

const VMAFLAG_NAMES: &[FlagName] = &[
    FlagName {
        mask: 1 << 0,
        name: b"read",
    },
    FlagName {
        mask: 1 << 1,
        name: b"write",
    },
    FlagName {
        mask: 1 << 2,
        name: b"exec",
    },
    FlagName {
        mask: 1 << 3,
        name: b"shared",
    },
    FlagName {
        mask: 1 << 4,
        name: b"mayread",
    },
    FlagName {
        mask: 1 << 5,
        name: b"maywrite",
    },
    FlagName {
        mask: 1 << 6,
        name: b"mayexec",
    },
    FlagName {
        mask: 1 << 7,
        name: b"mayshare",
    },
    FlagName {
        mask: 1 << 8,
        name: b"growsdown",
    },
    FlagName {
        mask: 1 << 9,
        name: b"uffd_missing",
    },
    FlagName {
        mask: 1 << 10,
        name: b"pfnmap",
    },
    FlagName {
        mask: 1 << 11,
        name: b"maybe_guard",
    },
    FlagName {
        mask: 1 << 12,
        name: b"maybe_uffd_poison",
    },
    FlagName {
        mask: 1 << 13,
        name: b"locked",
    },
    FlagName {
        mask: 1 << 14,
        name: b"io",
    },
    FlagName {
        mask: 1 << 15,
        name: b"seqread",
    },
    FlagName {
        mask: 1 << 16,
        name: b"randread",
    },
    FlagName {
        mask: 1 << 17,
        name: b"dontcopy",
    },
    FlagName {
        mask: 1 << 18,
        name: b"dontexpand",
    },
    FlagName {
        mask: 1 << 19,
        name: b"lockonfault",
    },
    FlagName {
        mask: 1 << 20,
        name: b"account",
    },
    FlagName {
        mask: 1 << 21,
        name: b"noreserve",
    },
    FlagName {
        mask: 1 << 22,
        name: b"hugetlb",
    },
    FlagName {
        mask: 1 << 23,
        name: b"sync",
    },
    FlagName {
        mask: 1 << 24,
        name: b"arch_1",
    },
    FlagName {
        mask: 1 << 25,
        name: b"wipeonfork",
    },
    FlagName {
        mask: 1 << 26,
        name: b"dontdump",
    },
    FlagName {
        mask: 1 << 28,
        name: b"mixedmap",
    },
    FlagName {
        mask: 1 << 29,
        name: b"hugepage",
    },
    FlagName {
        mask: 1 << 30,
        name: b"nohugepage",
    },
    FlagName {
        mask: 1 << 40,
        name: b"droppable",
    },
    FlagName {
        mask: 1 << 31,
        name: b"mergeable",
    },
];

const GFP_DMA: u64 = 1 << 0;
const GFP_HIGHMEM: u64 = 1 << 1;
const GFP_DMA32: u64 = 1 << 2;
const GFP_MOVABLE: u64 = 1 << 3;
const GFP_HIGH: u64 = 1 << 5;
const GFP_IO: u64 = 1 << 6;
const GFP_FS: u64 = 1 << 7;
const GFP_DIRECT_RECLAIM: u64 = 1 << 10;
const GFP_KSWAPD_RECLAIM: u64 = 1 << 11;
const GFP_NOWARN: u64 = 1 << 13;
const GFP_COMP: u64 = 1 << 18;
const GFP_NOMEMALLOC: u64 = 1 << 19;
const GFP_HARDWALL: u64 = 1 << 20;
const GFP_ACCOUNT: u64 = 1 << 22;
const GFP_RECLAIM: u64 = GFP_DIRECT_RECLAIM | GFP_KSWAPD_RECLAIM;
const GFP_ATOMIC: u64 = GFP_HIGH | GFP_KSWAPD_RECLAIM;
const GFP_KERNEL: u64 = GFP_RECLAIM | GFP_IO | GFP_FS;
const GFP_KERNEL_ACCOUNT: u64 = GFP_KERNEL | GFP_ACCOUNT;
const GFP_NOFS: u64 = GFP_RECLAIM | GFP_IO;
const GFP_NOIO: u64 = GFP_RECLAIM;
const GFP_NOWAIT: u64 = GFP_KSWAPD_RECLAIM | GFP_NOWARN;
const GFP_USER: u64 = GFP_RECLAIM | GFP_IO | GFP_FS | GFP_HARDWALL;
const GFP_HIGHUSER: u64 = GFP_USER | GFP_HIGHMEM;
const GFP_HIGHUSER_MOVABLE: u64 = GFP_HIGHUSER | GFP_MOVABLE;
const GFP_TRANSHUGE_LIGHT: u64 =
    (GFP_HIGHUSER_MOVABLE | GFP_COMP | GFP_NOMEMALLOC | GFP_NOWARN) & !GFP_RECLAIM;
const GFP_TRANSHUGE: u64 = GFP_TRANSHUGE_LIGHT | GFP_DIRECT_RECLAIM;

const GFPFLAG_NAMES: &[FlagName] = &[
    FlagName {
        mask: GFP_TRANSHUGE,
        name: b"GFP_TRANSHUGE",
    },
    FlagName {
        mask: GFP_TRANSHUGE_LIGHT,
        name: b"GFP_TRANSHUGE_LIGHT",
    },
    FlagName {
        mask: GFP_HIGHUSER_MOVABLE,
        name: b"GFP_HIGHUSER_MOVABLE",
    },
    FlagName {
        mask: GFP_HIGHUSER,
        name: b"GFP_HIGHUSER",
    },
    FlagName {
        mask: GFP_USER,
        name: b"GFP_USER",
    },
    FlagName {
        mask: GFP_KERNEL_ACCOUNT,
        name: b"GFP_KERNEL_ACCOUNT",
    },
    FlagName {
        mask: GFP_KERNEL,
        name: b"GFP_KERNEL",
    },
    FlagName {
        mask: GFP_NOFS,
        name: b"GFP_NOFS",
    },
    FlagName {
        mask: GFP_ATOMIC,
        name: b"GFP_ATOMIC",
    },
    FlagName {
        mask: GFP_NOIO,
        name: b"GFP_NOIO",
    },
    FlagName {
        mask: GFP_NOWAIT,
        name: b"GFP_NOWAIT",
    },
    FlagName {
        mask: GFP_DMA,
        name: b"GFP_DMA",
    },
    FlagName {
        mask: GFP_DMA32,
        name: b"GFP_DMA32",
    },
    FlagName {
        mask: GFP_RECLAIM,
        name: b"__GFP_RECLAIM",
    },
    FlagName {
        mask: 1 << 0,
        name: b"__GFP_DMA",
    },
    FlagName {
        mask: 1 << 1,
        name: b"__GFP_HIGHMEM",
    },
    FlagName {
        mask: 1 << 2,
        name: b"__GFP_DMA32",
    },
    FlagName {
        mask: 1 << 3,
        name: b"__GFP_MOVABLE",
    },
    FlagName {
        mask: 1 << 4,
        name: b"__GFP_RECLAIMABLE",
    },
    FlagName {
        mask: 1 << 5,
        name: b"__GFP_HIGH",
    },
    FlagName {
        mask: 1 << 6,
        name: b"__GFP_IO",
    },
    FlagName {
        mask: 1 << 7,
        name: b"__GFP_FS",
    },
    FlagName {
        mask: 1 << 8,
        name: b"__GFP_ZERO",
    },
    FlagName {
        mask: 1 << 10,
        name: b"__GFP_DIRECT_RECLAIM",
    },
    FlagName {
        mask: 1 << 11,
        name: b"__GFP_KSWAPD_RECLAIM",
    },
    FlagName {
        mask: 1 << 12,
        name: b"__GFP_WRITE",
    },
    FlagName {
        mask: 1 << 13,
        name: b"__GFP_NOWARN",
    },
    FlagName {
        mask: 1 << 14,
        name: b"__GFP_RETRY_MAYFAIL",
    },
    FlagName {
        mask: 1 << 15,
        name: b"__GFP_NOFAIL",
    },
    FlagName {
        mask: 1 << 16,
        name: b"__GFP_NORETRY",
    },
    FlagName {
        mask: 1 << 17,
        name: b"__GFP_MEMALLOC",
    },
    FlagName {
        mask: 1 << 18,
        name: b"__GFP_COMP",
    },
    FlagName {
        mask: 1 << 19,
        name: b"__GFP_NOMEMALLOC",
    },
    FlagName {
        mask: 1 << 20,
        name: b"__GFP_HARDWALL",
    },
    FlagName {
        mask: 1 << 21,
        name: b"__GFP_THISNODE",
    },
    FlagName {
        mask: 1 << 22,
        name: b"__GFP_ACCOUNT",
    },
    FlagName {
        mask: 1 << 23,
        name: b"__GFP_ZEROTAGS",
    },
];

pub(super) fn write_flags(
    out: &mut Writer<'_>,
    args: &[PrintfArg<'_>],
    arg: &mut usize,
    spec: Spec,
    fmt: &[u8],
    i: &mut usize,
) -> Result<(), u8> {
    let kind = fmt.get(*i).copied().unwrap_or(0);
    if matches!(kind, b'p' | b'v' | b'g') {
        *i += 1;
    }
    while *i < fmt.len() && fmt[*i].is_ascii_alphanumeric() {
        *i += 1;
    }
    let flags = match args.get(*arg) {
        Some(PrintfArg::Ptr(0)) => {
            *arg += 1;
            write_str(out, b"(null)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Ptr(ptr)) if is_err_or_null(*ptr) || *ptr < 4096 => {
            *arg += 1;
            write_str(out, b"(efault)", spec_without_width(spec));
            return Ok(());
        }
        Some(PrintfArg::Int(value)) => {
            *arg += 1;
            *value as u64
        }
        _ => return Err(b'G'),
    };
    match kind {
        b'p' => write_page_flags(out, flags),
        b'v' => format_flags(out, flags, VMAFLAG_NAMES),
        b'g' => format_flags(out, flags, GFPFLAG_NAMES),
        _ => write_str(out, b"(%pG?)", spec),
    }
    Ok(())
}

fn write_page_flags(out: &mut Writer<'_>, flags: u64) {
    write_flag_hex(out, flags);
    out.push(b'(');
    let main = flags & PAGEFLAGS_MASK;
    let mut append = false;
    if main != 0 {
        format_flags(out, main, PAGEFLAG_NAMES);
        append = true;
    }
    if ZONES_WIDTH != 0 {
        if append {
            out.push(b'|');
        }
        write_bytes(out, b"zone=");
        write_dec(out, (flags >> ZONES_PGSHIFT) & ZONES_MASK);
    }
    out.push(b')');
}

fn format_flags(out: &mut Writer<'_>, mut flags: u64, names: &[FlagName]) {
    for entry in names {
        if flags == 0 {
            break;
        }
        if flags & entry.mask != entry.mask {
            continue;
        }
        write_bytes(out, entry.name);
        flags &= !entry.mask;
        if flags != 0 {
            out.push(b'|');
        }
    }
    if flags != 0 {
        write_flag_hex(out, flags);
    }
}

fn write_bytes(out: &mut Writer<'_>, text: &[u8]) {
    for byte in text {
        out.push(*byte);
    }
}

fn write_flag_hex(out: &mut Writer<'_>, value: u64) {
    out.push(b'0');
    out.push(b'x');
    write_hex(out, value);
}

fn write_hex(out: &mut Writer<'_>, mut value: u64) {
    let mut digits = [0u8; 16];
    let mut n = 0usize;
    if value == 0 {
        out.push(b'0');
        return;
    }
    while value > 0 {
        let nibble = (value & 0xf) as u8;
        digits[n] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        };
        value >>= 4;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(digits[n]);
    }
}

fn write_dec(out: &mut Writer<'_>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    if value == 0 {
        out.push(b'0');
        return;
    }
    while value > 0 {
        digits[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(digits[n]);
    }
}
