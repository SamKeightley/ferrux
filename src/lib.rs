// SPDX-License-Identifier: GPL-2.0-only
//! Native no-unsafe, zero-dependency Rust port of Linux kernel primitives.
//!
//! Slice 1 covers errno, bits, and bitmaps. Slice 2 adds list heads, rbtrees,
//! and cpumasks. Slice 3 adds hash lists and XArray-style sparse maps.
//! Slice 4 adds lockless-style lists and heapsort. Slice 5 adds IDR allocation
//! and `xa_alloc` on XArray. Slice 6 adds a bounded maple-tree range map. Slice 7 adds maple gap allocation. Slice 8 adds maple cyclic allocation. Slice 9 adds IDA bitmaps. Slice 10 adds `lib/string.c` helpers. Slice 11 adds maple prev/next walk. Slice 12 adds `skip_spaces` and `strim`. Slice 13 adds maple destroy. Slice 14 adds `sysfs_streq`. Slice 15 adds maple dup. Slice 16 adds `match_string`. Slice 17 adds `sysfs_match_string`. Slice 18 adds `kbasename`. Slice 19 adds `strreplace`. Slice 20 adds `memcpy_and_pad`. Slice 21 adds `memparse`. Slice 22 adds `get_option`. Slice 23 adds `get_options`. Slice 24 adds `parse_option_str`. Slice 25 adds `next_arg`. Slice 26 adds `kstrtoull`. Slice 27 adds `kstrtoll`. Slice 28 adds `kstrtouint` and `kstrtoint`. Slice 29 adds `kstrtou16` and `kstrtos16`. Slice 30 adds `kstrtou8` and `kstrtos8`. Slice 31 adds `kstrtobool`. Slice 32 adds `kstrtoudec64`. Slice 33 adds `kstrtodec64`. Slice 34 adds `hex_to_bin`. Slice 35 adds `hex2bin`. Slice 36 adds `bin2hex`. Slice 37 adds `hex_dump_to_buffer`. Slice 38 adds `mac_pton`. Slice 39 adds `uuid_parse`. Slice 40 adds `guid_parse`. Slice 41 adds `guid_equal` and `uuid_equal`. Slice 42 adds `guid_copy`, `uuid_copy`, `guid_is_null`, and `uuid_is_null`. Slice 43 adds `import_guid`, `export_guid`, `import_uuid`, and `export_uuid`. Slice 44 adds `bitmap_parselist`. Slice 45 adds `bitmap_parse`. Slice 46 adds `string_unescape`. Slice 47 adds `string_escape_mem`. Slice 48 adds `string_get_size`. Slice 49 adds `string_upper` and `string_lower`. Slice 50 adds `match_token`. Slice 51 adds `match_int`. Slice 52 adds `match_uint`. Slice 53 adds `match_u64`. Slice 54 adds `match_octal`. Slice 55 adds `match_hex`. Slice 56 adds `match_wildcard`. Slice 57 adds `match_strlcpy`. Slice 58 adds `string_is_terminated`. Slice 59 adds `lib/ctype.c` classifiers. Slice 60 adds `memweight`. Slice 61 adds `bcd2bin` and `bin2bcd`. Slice 62 adds `int_sqrt`. Slice 63 adds `int_pow`. Slice 64 adds `gcd`. Slice 65 adds `lcm`. Slice 66 adds `intlog2`. Slice 67 adds `intlog10`. Slice 68 adds `reciprocal_value`. Slice 69 adds `reciprocal_value_adv`. Slice 70 adds `rational_best_approximation`. Slice 71 adds `mul_u64_u64_div_u64`. Slice 72 adds `div64_u64`. Slice 73 adds `div64_s64`. Slice 74 adds `div_u64`. Slice 75 adds `div_s64`. Slice 76 adds `iter_div_u64_rem`. Slice 77 adds `mul_u64_u32_div`. Slice 78 adds `mul_u64_u64_shr`. Slice 79 adds `mul_u64_u32_shr`. Slice 80 adds `mul_s64_u64_shr`. Slice 81 adds `mul_u64_u32_add_u64_shr`. Slice 82 adds `polynomial_calc`. Slice 83 adds `cordic_calc_iq`. Slice 84 adds `crc8`. Slice 85 adds `crc7_be`. Slice 86 adds `crc4`. Slice 87 adds `crc16`. Slice 88 adds `crc_ccitt`. Slice 89 adds `crc_itu_t`. Slice 90 adds `crc_t10dif`. Slice 91 adds `crc32_le`. Slice 92 adds `crc32_be`. Slice 93 adds `crc32c`. Slice 94 adds `crc64_be`. Slice 95 adds `crc64_nvme`. Slice 96 adds `xxh64`. Slice 97 adds `xxh32`. Slice 98 adds `xxhash`. Slice 99 adds `bitrev`. Slice 100 adds `union_find`. Slice 101 adds `linear_range`. Slice 102 adds `win_minmax`. Slice 103 adds `ucs2_string`. Slice 104 adds `base64`. Slice 105 adds `bsearch`. Slice 106 adds `packing`. Slice 107 adds `glob`. Slice 108 adds `plist`. Slice 109 adds `min_heap`. Slice 110 adds `errseq`. Slice 111 adds `list_sort`. Slice 112 adds `sbitmap`. Slice 113 adds `bitfield`. Slice 114 adds `util_macros`. Slice 115 adds `overflow`. Slice 116 adds `checksum`. Slice 117 adds `bitops`. Slice 118 adds `kfifo`. Slice 119 adds `refcount`. Slice 120 adds `rcuref`. Slice 121 adds `once`. Slice 122 adds `lockref`. Slice 123 adds `siphash`. Slice 124 adds `interval_tree`. Slice 125 adds `sha1`. Slice 126 adds `sha256`. Slice 127 adds `sha512`. Slice 128 adds `sha3`. Slice 129 adds `blake2s`. Slice 130 adds `blake2b`. Slice 131 adds `md5`. Slice 132 adds `chacha`. Slice 133 adds `poly1305`. Slice 134 adds `chacha20poly1305`. Slice 135 adds `sm3`. Slice 136 adds `aes`. Slice 137 adds `aes_cbc`. Slice 138 adds `aes_cbc_cts`. Slice 139 adds `aes_ctr`. Slice 140 adds `aes_xctr`. Slice 141 adds `aes_xts`. Slice 142 adds `ghash` and `aes_gcm`. Slice 143 adds `aes_ccm`. Slice 144 adds `aes_cmac`. Slice 145 adds `nh`. Slice 146 adds `arc4`. Slice 147 adds `curve25519`. Slice 148 adds `des`. Slice 149 adds `aescfb`. Slice 150 adds `memneq`. Slice 151 adds `crypto_xor`. Slice 152 adds `hash_info`. Slice 153 adds `gf128mul`. Slice 154 adds `mldsa`. Slice 155 adds `842_decompress`. Slice 156 adds `lzo1x_decompress_safe`. Slice 157 adds `lz4_decompress`. Slice 158 adds `lz4_compress`. Slice 159 adds `lz4hc_compress`. Slice 160 adds `lzo1x_1_compress`. Slice 161 adds `zlib_inflate`. Slice 162 adds `zlib_deflate`. Slice 163 adds `xz_dec`, including CRC64 and SHA-256 checks and the BCJ filters. Slice 164 adds `zstd_decompress`. Slice 165 finishes dictionary and streaming decompression. Slice 166 adds `zstd` compression, including dictionary and streaming compression. Slice 167 adds `sw842_compress`. Slice 168 adds `bunzip2` decompression.

#![no_std]
#![forbid(unsafe_code)]

pub mod aes;
pub mod aes_cbc;
pub mod aes_ccm;
pub mod aes_cmac;
pub mod aes_ctr;
pub mod aes_gcm;
pub mod aes_xts;
pub mod aescfb;
pub mod arc4;
pub mod base64;
pub mod bcd;
pub mod bitfield;
pub mod bitmap;
pub mod bitops;
pub mod bitrev;
pub mod bits;
pub mod blake2b;
pub mod blake2s;
pub mod bsearch;
pub mod bunzip2;
pub mod chacha;
pub mod chacha20poly1305;
pub mod checksum;
pub mod cmdline;
pub mod cordic;
pub mod cpumask;
pub mod crc16;
pub mod crc32;
pub mod crc4;
pub mod crc64;
pub mod crc7;
pub mod crc8;
pub mod crc_ccitt;
pub mod crc_itu_t;
pub mod crc_t10dif;
pub mod crypto_xor;
pub mod ctype;
pub mod curve25519;
pub mod des;
pub mod errno;
pub mod errseq;
pub mod gf128mul;
pub mod ghash;
pub mod glob;
pub mod hash_info;
pub mod hex;
pub mod hlist;
pub mod ida;
pub mod idr;
pub mod interval_tree;
pub mod kfifo;
pub mod kstrtox;
pub mod linear_range;
pub mod list;
pub mod list_sort;
pub mod llist;
pub mod lockref;
pub mod lz4;
pub mod lz4hc;
pub mod lzo;
pub mod maple;
pub mod math;
pub mod md5;
pub mod memneq;
pub mod min_heap;
pub mod mldsa;
pub mod nh;
pub mod once;
pub mod overflow;
pub mod packing;
pub mod parser;
pub mod plist;
pub mod poly1305;
pub mod rbtree;
pub mod rcuref;
pub mod refcount;
pub mod sbitmap;
pub mod sha1;
pub mod sha256;
pub mod sha3;
pub mod sha512;
pub mod siphash;
pub mod sm3;
pub mod sort;
pub mod string;
pub mod sw842;
pub mod sw842_compress;
pub mod ucs2_string;
pub mod union_find;
pub mod util_macros;
pub mod uuid;
pub mod win_minmax;
pub mod xarray;
pub mod xxhash;
pub mod xz_bcj;
pub mod xz_dec;
pub mod xz_lzma2;
pub mod zlib_deflate;
pub mod zlib_inflate;
pub mod zlib_inftrees;
pub mod zlib_trees;
pub mod zstd;
pub mod zstd_compress;
pub mod zstd_cstream;
pub mod zstd_stream;

pub use bitmap::Bitmap;
pub use bits::{BITS_PER_BYTE, BITS_PER_LONG, Word};
pub use cpumask::CpuMask;
pub use errno::Errno;
pub use hlist::HlistHead;
pub use ida::Ida;
pub use idr::Idr;
pub use list::ListHead;
pub use llist::LlistHead;
pub use maple::MapleTree;
pub use rbtree::RbTree;
pub use xarray::{XArray, XaLimit};
