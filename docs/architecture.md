# Architecture Overview — ferrux

> Keep this document concise and high-signal so any engineer or coding agent can understand the system in one read. Update it when boundaries or data flows change.

## System Summary

`ferrux` is a native Rust rewrite of the Linux kernel. The crate is `#![no_std]`, forbids `unsafe`, and takes zero crates.io dependencies. Linux C and in-tree Rust-for-Linux code are semantic oracles only.

Slice 1 ports errno, 64-bit bit helpers, and bitmaps. Slice 2 adds index-linked lists, red-black trees, and cpumasks. Slice 3 adds hash lists and XArray maps. Slice 4 adds llist and heapsort. Slice 5 adds IDR and `xa_alloc`. Slice 6 adds a bounded maple-tree range map without RCU or the full C node-type matrix. Slice 7 adds lowest/highest gap allocation. Slice 8 adds cyclic single-index allocation. Slice 9 adds IDA bitmaps. Slice 10 adds bounded `lib/string.c` helpers. Slice 11 adds maple prev/next walk. Slice 12 adds `skip_spaces` and `strim`. Slice 13 adds maple destroy. Slice 14 adds `sysfs_streq`. Slice 15 adds maple dup. Slice 16 adds `match_string`. Slice 17 adds `sysfs_match_string`. Slice 18 adds `kbasename`. Slice 19 adds `strreplace`. Slice 20 adds `memcpy_and_pad`. Slice 21 adds `memparse`. Slice 22 adds `get_option`. Slice 23 adds `get_options`. Slice 24 adds `parse_option_str`. Slice 25 adds `next_arg`. Slice 26 adds `kstrtoull`. Slice 27 adds `kstrtoll`. Slice 28 adds `kstrtouint` and `kstrtoint`. Slice 29 adds `kstrtou16` and `kstrtos16`. Slice 30 adds `kstrtou8` and `kstrtos8`. Slice 31 adds `kstrtobool`. Slice 32 adds `kstrtoudec64`. Slice 33 adds `kstrtodec64`. Slice 34 adds `hex_to_bin`. Slice 35 adds `hex2bin`. Slice 36 adds `bin2hex`. Slice 37 adds `hex_dump_to_buffer`. Slice 38 adds `mac_pton`. Slice 39 adds `uuid_parse`. Slice 40 adds `guid_parse`. Slice 41 adds `guid_equal` and `uuid_equal`. Slice 42 adds `guid_copy`, `uuid_copy`, `guid_is_null`, and `uuid_is_null`. Slice 43 adds `import_guid`, `export_guid`, `import_uuid`, and `export_uuid`. Slice 44 adds `bitmap_parselist`. Slice 45 adds `bitmap_parse`. Slice 46 adds `string_unescape`. Slice 47 adds `string_escape_mem`. Slice 48 adds `string_get_size`. Slice 49 adds `string_upper` and `string_lower`. Slice 50 adds `match_token`. Slice 51 adds `match_int`. Slice 52 adds `match_uint`. Slice 53 adds `match_u64`. Slice 54 adds `match_octal`. Slice 55 adds `match_hex`. Slice 56 adds `match_wildcard`. Slice 57 adds `match_strlcpy`. Slice 58 adds `string_is_terminated`. Slice 59 adds `lib/ctype.c` classifiers. Slice 60 adds `memweight`. Slice 61 adds `bcd2bin` and `bin2bcd`. Slice 62 adds `int_sqrt`. Slice 63 adds `int_pow`. Slice 64 adds `gcd`. Slice 65 adds `lcm`. Slice 66 adds `intlog2`. Slice 67 adds `intlog10`. Slice 68 adds `reciprocal_value`. Slice 69 adds `reciprocal_value_adv`. Slice 70 adds `rational_best_approximation`. Slice 71 adds `mul_u64_u64_div_u64`. Slice 72 adds `div64_u64`. Slice 73 adds `div64_s64`. Slice 74 adds `div_u64`. Slice 75 adds `div_s64`. Slice 76 adds `iter_div_u64_rem`. Slice 77 adds `mul_u64_u32_div`. Slice 78 adds `mul_u64_u64_shr`. Slice 79 adds `mul_u64_u32_shr`. Slice 80 adds `mul_s64_u64_shr`. Slice 81 adds `mul_u64_u32_add_u64_shr`. Slice 82 adds `polynomial_calc`. Slice 83 adds `cordic_calc_iq`. Slice 84 adds `crc8`. Slice 85 adds `crc7_be`. Slice 86 adds `crc4`. Slice 87 adds `crc16`. Slice 88 adds `crc_ccitt`. Slice 89 adds `crc_itu_t`. Slice 90 adds `crc_t10dif`. Slice 91 adds `crc32_le`. Slice 92 adds `crc32_be`. Slice 93 adds `crc32c`. Slice 94 adds `crc64_be`. Slice 95 adds `crc64_nvme`. Slice 96 adds `xxh64`. Slice 97 adds `xxh32`. Slice 98 adds `xxhash`. Slice 99 adds `bitrev`. Slice 100 adds `union_find`. Slice 101 adds `linear_range`. Slice 102 adds `win_minmax`. Slice 103 adds `ucs2_string`. Slice 104 adds `base64`. Slice 105 adds `bsearch`. Slice 106 adds `packing`. Slice 107 adds `glob`. Slice 108 adds `plist`. Slice 109 adds `min_heap`. Slice 110 adds `errseq`. Slice 111 adds `list_sort`. Slice 112 adds `sbitmap`. Slice 113 adds `bitfield`. Slice 114 adds `util_macros`. Slice 115 adds `overflow`. Slice 116 adds `checksum`. Slice 117 adds `bitops`. Slice 118 adds `kfifo`. Slice 119 adds `refcount`. Slice 120 adds `rcuref`. Slice 121 adds `once`. Slice 122 adds `lockref`. Slice 123 adds `siphash`. Slice 124 adds `interval_tree`. Slice 125 adds `sha1`. Slice 126 adds `sha256`. Slice 127 adds `sha512`. Slice 128 adds `sha3`. Slice 129 adds `blake2s`. Slice 130 adds `blake2b`. Slice 131 adds `md5`. Slice 132 adds `chacha`. Slice 133 adds `poly1305`. Slice 134 adds `chacha20poly1305`. Slice 135 adds `sm3`. Slice 136 adds `aes`. Slice 137 adds `aes_cbc`. Slice 138 adds `aes_cbc_cts`. Slice 139 adds `aes_ctr`. Slice 140 adds `aes_xctr`. Slice 141 adds `aes_xts`. Slice 142 adds `ghash` and `aes_gcm`. Slice 143 adds `aes_ccm`. Slice 144 adds `aes_cmac`. Slice 145 adds `nh`. Slice 146 adds `arc4`. Slice 147 adds `curve25519`. Slice 148 adds `des`. Slice 149 adds `aescfb`. Slice 150 adds `memneq`. Slice 151 adds `crypto_xor`. Slice 152 adds `hash_info`. Slice 153 adds `gf128mul`. Slice 154 adds `mldsa`. Slice 155 adds `842_decompress`. Slice 156 adds `lzo1x_decompress_safe`. Slice 157 adds `lz4_decompress`. Slice 158 adds `lz4_compress`. Slice 159 adds `lz4hc_compress`. Slice 160 adds `lzo1x_1_compress`. Slice 161 adds `zlib_inflate`. Slice 162 adds `zlib_deflate`. Slice 163 adds `xz_dec`, including CRC64 and SHA-256 checks and the BCJ filters.

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Errno table | [`src/errno.rs`](../src/errno.rs) | Generic uapi codes 1–134, aliases, and kernel-internal codes 512–531 |
| Bit helpers | [`src/bits.rs`](../src/bits.rs) | `BITS_PER_LONG = 64`, `BIT`, `GENMASK`, first/last word masks |
| Bitmap / find-bit | [`src/bitmap.rs`](../src/bitmap.rs) | Linux bitmap ops plus `bitmap_parselist` and `bitmap_parse` |
| List heads | [`src/list.rs`](../src/list.rs) | Linux `list_head` add/del/splice/rotate on arena indices |
| Red-black tree | [`src/rbtree.rs`](../src/rbtree.rs) | Linux `lib/rbtree.c` insert/erase with keyed lookup |
| Cpumask | [`src/cpumask.rs`](../src/cpumask.rs) | Linux `cpumask_*` ops over the bitmap core |
| Hash lists | [`src/hlist.rs`](../src/hlist.rs) | Linux `hlist_head` add/del/move on arena indices |
| XArray | [`src/xarray.rs`](../src/xarray.rs) | Sparse `u64` map with 64-slot radix nodes |
| Lockless lists | [`src/llist.rs`](../src/llist.rs) | Linux `llist` add/del/reverse on arena indices |
| Heapsort | [`src/sort.rs`](../src/sort.rs) | Linux `lib/sort.c` in-place heapsort |
| IDR | [`src/idr.rs`](../src/idr.rs) | Linux `idr_alloc` / find / remove on XArray |
| Maple tree | [`src/maple.rs`](../src/maple.rs) | Inclusive range store, load, insert, erase, gap allocation, walk, destroy, and dup |
| IDA | [`src/ida.rs`](../src/ida.rs) | Linux `ida_alloc_range` / `ida_free` on a bitmap |
| String helpers | [`src/string.rs`](../src/string.rs) | Linux string ops plus helpers through `memweight` |
| Cmdline parse | [`src/cmdline.rs`](../src/cmdline.rs) | Linux `memparse`, `get_option`, `get_options`, `parse_option_str`, and `next_arg` |
| Integer conversion | [`src/kstrtox.rs`](../src/kstrtox.rs) | Linux `kstrto*` parsers, `kstrtobool`, and scaled decimals |
| Hex conversion | [`src/hex.rs`](../src/hex.rs) | Linux hex helpers through `mac_pton` |
| UUID parse | [`src/uuid.rs`](../src/uuid.rs) | Linux UUID/GUID parse, equality, copy, null, import, and export |
| Option parse | [`src/parser.rs`](../src/parser.rs) | Linux `match_token` patterns, captured ranges, integer parsers, `match_wildcard`, and `match_strlcpy` |
| Ctype | [`src/ctype.rs`](../src/ctype.rs) | Linux `lib/ctype.c` classifiers, including Latin-1 |
| BCD | [`src/bcd.rs`](../src/bcd.rs) | Linux `bcd2bin`, `bin2bcd`, and `bcd_is_valid` |
| Integer math | [`src/math.rs`](../src/math.rs) | Linux `int_sqrt`, `int_sqrt64`, `int_pow`, `gcd`, `lcm`, `intlog2`, `intlog10`, `reciprocal_value`, `reciprocal_value_adv`, `rational_best_approximation`, `mul_u64_u64_div_u64`, `div64_u64`, `div64_s64`, `div_u64`, `div_s64`, `iter_div_u64_rem`, `mul_u64_u32_div`, `mul_u64_u64_shr`, `mul_u64_u32_shr`, `mul_s64_u64_shr`, `mul_u64_u32_add_u64_shr`, and `polynomial_calc` |
| CORDIC | [`src/cordic.rs`](../src/cordic.rs) | Linux `cordic_calc_iq` I/Q coordinates scaled by `2^16` |
| CRC-8 | [`src/crc8.rs`](../src/crc8.rs) | Linux `crc8`, `crc8_populate_msb`, and `crc8_populate_lsb` |
| CRC-7 | [`src/crc7.rs`](../src/crc7.rs) | Linux `crc7_be` left-aligned CRC-7 |
| CRC-4 | [`src/crc4.rs`](../src/crc4.rs) | Linux `crc4` nibble CRC with polynomial `0b10111` |
| CRC-16 | [`src/crc16.rs`](../src/crc16.rs) | Linux `crc16` with polynomial `0x8005` |
| CRC-CCITT | [`src/crc_ccitt.rs`](../src/crc_ccitt.rs) | Linux `crc_ccitt` and `crc_ccitt_byte` with reflected polynomial `0x8408` |
| CRC ITU-T | [`src/crc_itu_t.rs`](../src/crc_itu_t.rs) | Linux `crc_itu_t` and `crc_itu_t_byte` with polynomial `0x1021` |
| CRC T10 DIF | [`src/crc_t10dif.rs`](../src/crc_t10dif.rs) | Linux `crc_t10dif` and `crc_t10dif_update` with polynomial `0x8BB7` |
| CRC-32 | [`src/crc32.rs`](../src/crc32.rs) | Linux `crc32_le`, `crc32`, `crc32_be`, and `crc32c` |
| CRC-64 | [`src/crc64.rs`](../src/crc64.rs) | Linux `crc64_be` and `crc64_nvme` |
| xxHash | [`src/xxhash.rs`](../src/xxhash.rs) | Linux `xxh32`, `xxh64`, `xxhash`, and streaming `Xxh64State` |
| Bit reverse | [`src/bitrev.rs`](../src/bitrev.rs) | Linux `bitrev8`, `bitrev16`, `bitrev32`, and `bitrev8x4` |
| Union-find | [`src/union_find.rs`](../src/union_find.rs) | Linux `uf_find` and `uf_union` on arena indices |
| Linear range | [`src/linear_range.rs`](../src/linear_range.rs) | Linux `linear_range_*` selector and value maps |
| Windowed min/max | [`src/win_minmax.rs`](../src/win_minmax.rs) | Linux `minmax_running_min` and `minmax_running_max` |
| UCS-2 strings | [`src/ucs2_string.rs`](../src/ucs2_string.rs) | Linux `ucs2_strnlen`, `ucs2_strscpy`, `ucs2_strncmp`, and UTF-8 conversion |
| Base64 | [`src/base64.rs`](../src/base64.rs) | Linux `base64_encode` and `base64_decode` for STD, URL-safe, and IMAP |
| Binary search | [`src/bsearch.rs`](../src/bsearch.rs) | Linux `bsearch` over a sorted slice |
| Packing | [`src/packing.rs`](../src/packing.rs) | Linux `pack`, `unpack`, and `pack_fields` with layout quirks |
| Glob | [`src/glob.rs`](../src/glob.rs) | Linux `glob_match` and `glob_match_len` |
| Priority list | [`src/plist.rs`](../src/plist.rs) | Linux `plist_add`, `plist_del`, and `plist_requeue` |
| Min-heap | [`src/min_heap.rs`](../src/min_heap.rs) | Linux `min_heap_push`, `min_heap_pop`, `min_heap_del`, and `min_heapify_all` |
| Error sequence | [`src/errseq.rs`](../src/errseq.rs) | Linux `errseq_set`, `errseq_sample`, `errseq_check`, and `errseq_check_and_advance` |
| List sort | [`src/list_sort.rs`](../src/list_sort.rs) | Linux `list_sort` stable mergesort |
| Scalable bitmap | [`src/sbitmap.rs`](../src/sbitmap.rs) | Linux `sbitmap_get`, `sbitmap_put`, and `sbitmap_weight` |
| Bitfield | [`src/bitfield.rs`](../src/bitfield.rs) | Linux `FIELD_GET`, `FIELD_PREP`, `FIELD_FIT`, and typed `*_encode_bits` |
| Util macros | [`src/util_macros.rs`](../src/util_macros.rs) | Linux `find_closest` and `find_closest_descending` |
| Overflow | [`src/overflow.rs`](../src/overflow.rs) | Linux `check_*_overflow`, `size_*`, and `overflows_type` |
| Checksum | [`src/checksum.rs`](../src/checksum.rs) | Linux `csum_partial`, `csum_fold`, `ip_fast_csum`, and `csum_ipv6_magic` |
| Bitops | [`src/bitops.rs`](../src/bitops.rs) | Linux `ffs`, `fls`, `hweight`, rotates, and non-atomic bit ops |
| Kfifo | [`src/kfifo.rs`](../src/kfifo.rs) | Linux `kfifo_in`, `kfifo_out`, `kfifo_put`, `kfifo_get`, and `kfifo_peek` |
| Refcount | [`src/refcount.rs`](../src/refcount.rs) | Linux `refcount_inc`, `refcount_dec_and_test`, and saturating add/sub |
| RCU refcount | [`src/rcuref.rs`](../src/rcuref.rs) | Linux `rcuref_get`, `rcuref_put`, and `rcuref_is_dead` |
| Once | [`src/once.rs`](../src/once.rs) | Linux `DO_ONCE`, `DO_ONCE_LITE`, and `call_once` |
| Lockref | [`src/lockref.rs`](../src/lockref.rs) | Linux `lockref_get`, `lockref_put_or_lock`, and `lockref_mark_dead` |
| SipHash | [`src/siphash.rs`](../src/siphash.rs) | Linux `siphash`, `hsiphash`, and the `siphash_*u64` helpers |
| Interval tree | [`src/interval_tree.rs`](../src/interval_tree.rs) | Linux `interval_tree_insert`, `interval_tree_iter_first`, and span iteration |
| SHA-1 | [`src/sha1.rs`](../src/sha1.rs) | Linux `sha1`, `sha1_update`, and `hmac_sha1` |
| SHA-256 | [`src/sha256.rs`](../src/sha256.rs) | Linux `sha224`, `sha256`, and the matching HMAC helpers |
| SHA-512 | [`src/sha512.rs`](../src/sha512.rs) | Linux `sha384`, `sha512`, and the matching HMAC helpers |
| SHA-3 | [`src/sha3.rs`](../src/sha3.rs) | Linux `sha3_256`, `sha3_512`, `shake128`, and `shake256` |
| BLAKE2s | [`src/blake2s.rs`](../src/blake2s.rs) | Linux `blake2s`, `blake2s_init_key`, and incremental update/final |
| BLAKE2b | [`src/blake2b.rs`](../src/blake2b.rs) | Linux `blake2b`, `blake2b_init_key`, and incremental update/final |
| MD5 | [`src/md5.rs`](../src/md5.rs) | Linux `md5`, `md5_update`, and `hmac_md5` |
| ChaCha | [`src/chacha.rs`](../src/chacha.rs) | Linux `chacha_crypt`, `chacha20_block`, and `hchacha_block` |
| Poly1305 | [`src/poly1305.rs`](../src/poly1305.rs) | Linux `poly1305_init`, `poly1305_update`, and `poly1305_final` |
| ChaCha20-Poly1305 | [`src/chacha20poly1305.rs`](../src/chacha20poly1305.rs) | Linux `chacha20poly1305_encrypt` and `xchacha20poly1305_encrypt` |
| SM3 | [`src/sm3.rs`](../src/sm3.rs) | Linux `sm3`, `sm3_update`, and `sm3_final` |
| AES | [`src/aes.rs`](../src/aes.rs) | Linux `aes_preparekey`, `aes_encrypt`, `aes_decrypt`, and `aes_ecb_encrypt` |
| AES-CBC | [`src/aes_cbc.rs`](../src/aes_cbc.rs) | Linux `aes_cbc_encrypt`, `aes_cbc_decrypt`, `aes_cbc_cts_encrypt`, and `aes_cbc_cts_decrypt` |
| AES-CTR | [`src/aes_ctr.rs`](../src/aes_ctr.rs) | Linux `aes_ctr` and `aes_xctr` |
| AES-XTS | [`src/aes_xts.rs`](../src/aes_xts.rs) | Linux `aes_xts_preparekey`, `aes_xts_encrypt`, and `aes_xts_decrypt` |
| GHASH | [`src/ghash.rs`](../src/ghash.rs) | Linux `ghash_preparekey`, `ghash`, `polyval`, and GF(2^128) multiply |
| AES-GCM | [`src/aes_gcm.rs`](../src/aes_gcm.rs) | Linux `aes_gcm_preparekey`, `aes_gcm_encrypt`, and `aes_gcm_decrypt` |
| AES-CCM | [`src/aes_ccm.rs`](../src/aes_ccm.rs) | Linux `aes_ccm_preparekey`, `aes_ccm_encrypt`, and `aes_ccm_decrypt` |
| AES-CMAC | [`src/aes_cmac.rs`](../src/aes_cmac.rs) | Linux `aes_cmac_preparekey`, `aes_cmac`, `aes_xcbcmac_preparekey`, and `aes_cbcmac` |
| NH | [`src/nh.rs`](../src/nh.rs) | Linux `nh` Adiantum almost-universal hash |
| ARC4 | [`src/arc4.rs`](../src/arc4.rs) | Linux `arc4_setkey` and `arc4_crypt` |
| Curve25519 | [`src/curve25519.rs`](../src/curve25519.rs) | Linux `curve25519`, `curve25519_generic`, and `curve25519_generate_public` |
| DES | [`src/des.rs`](../src/des.rs) | Linux `des_expand_key`, `des_encrypt`, `des_decrypt`, and DES3-EDE |
| AES-CFB | [`src/aescfb.rs`](../src/aescfb.rs) | Linux `aescfb_encrypt` and `aescfb_decrypt` |
| memneq | [`src/memneq.rs`](../src/memneq.rs) | Linux `__crypto_memneq` and `crypto_memneq` |
| crypto_xor | [`src/crypto_xor.rs`](../src/crypto_xor.rs) | Linux `__crypto_xor`, `crypto_xor`, and `crypto_xor_cpy` |
| hash_info | [`src/hash_info.rs`](../src/hash_info.rs) | Linux `hash_algo_name` and `hash_digest_size` |
| gf128mul | [`src/gf128mul.rs`](../src/gf128mul.rs) | Linux `gf128mul_lle`, `gf128mul_x_lle`, `gf128mul_x_bbe`, `gf128mul_x_ble`, and `gf128mul_x8_ble` |
| mldsa | [`src/mldsa.rs`](../src/mldsa.rs) | Linux `mldsa_verify` for ML-DSA-44, ML-DSA-65, and ML-DSA-87 |
| sw842 | [`src/sw842.rs`](../src/sw842.rs) | Linux `sw842_decompress` |
| lzo | [`src/lzo.rs`](../src/lzo.rs) | Linux `lzo1x_decompress_safe`, `lzo1x_1_compress`, and `lzorle1x_1_compress` |
| lz4 | [`src/lz4.rs`](../src/lz4.rs) | Linux `LZ4_decompress_safe`, `LZ4_decompress_safe_partial`, and `LZ4_compress_default` |
| lz4hc | [`src/lz4hc.rs`](../src/lz4hc.rs) | Linux `LZ4_compress_HC` |
| zlib_inflate | [`src/zlib_inflate.rs`](../src/zlib_inflate.rs) | Linux `zlib_inflate` |
| zlib_deflate | [`src/zlib_deflate.rs`](../src/zlib_deflate.rs) | Linux `zlib_deflate` |
| xz_dec | [`src/xz_dec.rs`](../src/xz_dec.rs) | Linux `xz_dec_run`, CRC32/CRC64/SHA-256 checks, and BCJ filters |
| zstd | [`src/zstd.rs`](../src/zstd.rs) | Linux `ZSTD_decompress`, dictionaries, Huffman and FSE blocks, and xxHash64 checksums |
| zstd_stream | [`src/zstd_stream.rs`](../src/zstd_stream.rs) | Linux `ZSTD_decompressStream` across chunked input and output |
| uapi | [`src/uapi.rs`](../src/uapi.rs) | Typed `x86_64` syscall numbers, capability flags, `UtsName`, and `HardwareEffect` batch |
| hal_tcb | [`src/hal_tcb.rs`](../src/hal_tcb.rs) | Sanitized `UserContext` and `HardwareSubstrate` Framekernel Ring-B contract |
| elf64 | [`src/elf64.rs`](../src/elf64.rs) | Safe slice-based static `ET_EXEC`/`ET_DYN` `x86_64` ELF64 loader |
| ipc | [`src/ipc.rs`](../src/ipc.rs) | Bounded anonymous `Pipe` ring buffer with `EPIPE`/`EAGAIN`/EOF semantics |
| ferrux-types | [`crates/ferrux-types/src/lib.rs`](../crates/ferrux-types/src/lib.rs) | `#![no_std]` `Errno`, `Pid`, `Fd`, `VirtAddr`, `Timespec`, and generational `Arena<T, N>` |
| ferrux-abi | [`crates/ferrux-abi/src/lib.rs`](../crates/ferrux-abi/src/lib.rs) | `#![no_std]` `x86_64` syscall decoder, `SyscallReq`/`SyscallResp`, and `HardwareEffect` |
| ferrux-hal-tcb | [`crates/ferrux-hal-tcb/src/lib.rs`](../crates/ferrux-hal-tcb/src/lib.rs) | `#![no_std]` `HardwareSubstrate` Ring-B verified boundary contract |
| ferrux-mm | [`crates/ferrux-mm/src/lib.rs`](../crates/ferrux-mm/src/lib.rs) | `#![no_std]` deterministic VMA table, `SafeFrame` pool, `brk`/`mmap`/`munmap` |
| ferrux-vfs | [`crates/ferrux-vfs/src/lib.rs`](../crates/ferrux-vfs/src/lib.rs) | `#![no_std]` deterministic RamFS, `/dev/{null,zero,console}`, and FD tables |
| ferrux-sched | [`crates/ferrux-sched/src/lib.rs`](../crates/ferrux-sched/src/lib.rs) | `#![no_std]` virtual-deadline fuel scheduler with canonical `Pid` tie-breaking |
| ferrux-kernel | [`crates/ferrux-kernel/src/lib.rs`](../crates/ferrux-kernel/src/lib.rs) | `#![no_std]` `DeterministicKernel::step()` state machine, invariant auditor, and Kani harness |
| ferrux-sim | [`crates/ferrux-sim/src/main.rs`](../crates/ferrux-sim/src/main.rs) | Multi-process Deterministic Simulation Testing (DST) runner and FNV-1a digest verifier |

## Key Invariants & Contracts

1. Keep root AGENTS.md under 100 lines.
2. Run Single -> Affected -> Full verification before completion.
3. `unsafe_code` stays forbidden; no crates.io dependencies.
4. Bitmap comparisons ignore unused bits past `nbits` in the last word.
5. Short bitmap slices fail with `Errno::EINVAL` instead of reading past the buffer.
6. List, hlist, and rbtree links are arena indices; nodes cannot be double-linked.
7. XArray store grows the radix tree as needed and returns `ENOMEM` when the node arena is full.
8. `llist` chains are newest-first; `sort` uses Linux `cmp_int` signs and is not stable.
9. `xa_alloc` returns `EBUSY` when a range is full; `idr_alloc` maps that to `ENOSPC`.
10. Maple ranges are inclusive and non-overlapping after every store or erase.
11. Gap allocation searches `[min, max]` for a free window of `size` indices.
12. Cyclic allocation searches from `*next`, then wraps to `range_lo`.
13. Maple `find` advances past the found range; `next`/`prev` skip the current range.
14. IDA allocation returns the lowest free ID in an inclusive range.
15. C-string helpers stop at the first NUL or the slice end; truncated `sized_strscpy` returns `E2BIG`.
16. `strim` trims trailing Linux whitespace in place and returns the `skip_spaces` index.
17. Maple `destroy` drops every stored entry and leaves the tree empty.
18. `sysfs_streq` treats a single trailing newline as equivalent to NUL.
19. Maple `dup` copies into an empty destination and returns `ENOMEM` if the arena is short.
20. `match_string` returns the first matching index, or `EINVAL` on a miss.
21. `sysfs_match_string` uses `sysfs_streq`, so a trailing newline still matches.
22. `kbasename` returns the index after the last `/`.
23. `strreplace` rewrites matching bytes until the first NUL.
24. `memcpy_and_pad` copies `count` bytes and pads any remaining `dest` bytes.
25. `memparse` applies a size suffix after a base-0 integer and saturates on overflow.
26. `get_option` returns 0, 1, 2, or 3 for no integer, integer, comma, or hyphen.
27. `get_options` writes the collected count to `ints[0]` and expands positive ranges.
28. `parse_option_str` matches only a whole comma-separated token.
29. `next_arg` splits one `param[=value]` token and writes NULs over separators.
30. `kstrtoull` accepts an optional `+` and one trailing newline; overflow is `ERANGE`.
31. `kstrtoll` also accepts a leading `-`; values outside `i64` return `ERANGE`.
32. `kstrtouint` and `kstrtoint` reject values that do not fit in 32 bits.
33. `kstrtou16` and `kstrtos16` reject values that do not fit in 16 bits.
34. `kstrtou8` and `kstrtos8` reject values that do not fit in 8 bits.
35. `kstrtobool` matches a prefix such as `y`, `n`, `on`, or `off`.
36. `kstrtoudec64` scales a decimal by `10^scale` and truncates extra digits.
37. `kstrtodec64` also accepts a leading `-`; values outside `i64` return `ERANGE`.
38. `hex_to_bin` maps one hex digit to `0..=15`; invalid input is `EINVAL`.
39. `hex2bin` writes `count` bytes from `2 * count` hex digits.
40. `bin2hex` writes lowercase hex and returns the index after the last digit.
41. `hex_dump_to_buffer` formats one hex line; groups 2/4/8 are little-endian.
42. `mac_pton` parses `xx:xx:xx:xx:xx:xx` and ignores trailing bytes.
43. `uuid_parse` reads the first 36 characters of a canonical UUID string.
44. `guid_parse` uses the same string and stores the first three fields little-endian.
45. `guid_equal` and `uuid_equal` compare all 16 bytes.
46. `guid_copy` and `uuid_copy` copy 16 bytes. `guid_is_null` and `uuid_is_null` test the all-zero value.
47. `import_*` and `export_*` copy 16 bytes; a short buffer returns `EINVAL`.
48. `bitmap_parselist` zeros the map, then sets comma-separated ranges and `used/group` patterns.
49. `bitmap_parse` reads comma-separated 32-bit hex chunks, least-significant chunk last.
50. `string_unescape` rewrites selected `\\` sequences and always writes a trailing NUL.
51. `string_escape_mem` quotes selected bytes and returns the untruncated length.
52. `string_get_size` formats a byte count to three significant figures.
53. `string_upper` and `string_lower` convert ASCII letters and copy the terminating NUL. A short destination returns `EINVAL`.
54. `match_token` matches the first table pattern and records up to three argument ranges.
55. `match_int` parses a captured substring with base 0. Trailing junk is ignored.
56. `match_uint` parses a captured substring as a whole decimal `u32`.
57. `match_u64` parses a captured substring as a whole base-0 `u64`.
58. `match_octal` parses a captured substring with base 8. Trailing junk is ignored.
59. `match_hex` parses a captured substring with base 16. Trailing junk is ignored.
60. `match_wildcard` matches `*` as zero or more bytes and `?` as one byte.
61. `match_strlcpy` copies a captured substring and returns its length.
62. `string_is_terminated` is true when a NUL appears in the first `len` bytes.
63. Ctype classifiers follow the Linux `_ctype` table, including Latin-1.
64. `memweight` counts set bits in a byte range.
65. `bcd2bin` and `bin2bcd` convert packed decimal bytes. Invalid nibbles are not rejected.
66. `int_sqrt` returns `floor(sqrt(x))`.
67. `int_pow` raises a `u64` base to an unsigned exponent. Overflow wraps.
68. `gcd` returns the greatest common divisor. `gcd(0, n)` is `n`.
69. `lcm` returns the least common multiple. A zero argument yields 0.
70. `intlog2` returns `log2(value) * 2^24`. Zero returns 0.
71. `intlog10` returns `log10(value) * 2^24`. Zero returns 0.
72. `reciprocal_value` builds a multiplier so `reciprocal_divide` matches `a / d`.
73. `reciprocal_value_adv` builds the advanced multiplier so `reciprocal_divide_adv` matches `n / d`.
74. `rational_best_approximation` returns a bounded continued-fraction convergent.
75. `mul_u64_u64_div_u64` returns `a * b / d` from a 128-bit product. Overflow and a zero divisor return `u64::MAX`.
76. `div64_u64` returns `dividend / divisor`. A zero divisor returns `u64::MAX`.
77. `div64_s64` returns signed `dividend / divisor` truncated toward zero. A zero divisor returns `i64::MAX`.
78. `div_u64` returns `dividend / divisor` for a `u32` divisor. A zero divisor returns `u64::MAX`.
79. `div_s64` returns signed `dividend / divisor` for an `i32` divisor. A zero divisor returns `i64::MAX`.
80. `iter_div_u64_rem` returns a `u32` quotient and `u64` remainder. A zero divisor returns `u32::MAX`.
81. `mul_u64_u32_div` returns `(a * mul) / divisor` truncated to 64 bits. A zero divisor returns `u64::MAX`.
82. `mul_u64_u64_shr` returns `(a * b) >> shift` truncated to 64 bits. A shift of 128 or more returns 0.
83. `mul_u64_u32_shr` returns `(a * mul) >> shift` truncated to 64 bits. A shift of 128 or more returns 0.
84. `mul_s64_u64_shr` returns the signed product shifted right, with wrapping negation for a negative multiplicand.
85. `mul_u64_u32_add_u64_shr` returns `(a * mul + b) >> shift` truncated to 64 bits. A shift of 128 or more returns 0.
86. `polynomial_calc` evaluates redistributed integer terms through the degree-0 terminator. A zero `total_divider` is treated as 1.
87. `cordic_calc_iq` returns cosine and sine scaled by `2^16`. Angles outside `[-180, 180]` are reduced first.
88. `crc8` folds bytes through a table built by `crc8_populate_msb` or `crc8_populate_lsb`.
89. `crc7_be` returns a left-aligned CRC-7. The least-significant bit stays 0.
90. `crc4` folds 4-bit nibbles of a value. `bits` is rounded up to a multiple of 4.
91. `crc16` folds bytes through the reflected CRC-16 table for polynomial `0x8005`.
92. `crc_ccitt` folds bytes through `crc_ccitt_byte` and the reflected CRC-CCITT table.
93. `crc_itu_t` folds bytes through `crc_itu_t_byte` and the CRC ITU-T V.41 table.
94. `crc_t10dif` starts from 0. `crc_t10dif_update` folds bytes through the T10 DIF table.
95. `crc32_le` folds bytes through the little-endian IEEE CRC-32 table. It does not invert the seed or result. `crc32` is an alias.
96. `crc32_be` folds bytes through the big-endian IEEE CRC-32 table. It does not invert the seed or result.
97. `crc32c` folds bytes through the Castagnoli CRC-32C table. It does not invert the seed or result.
98. `crc64_be` folds bytes through the big-endian ECMA-182 CRC-64 table.
99. `crc64_nvme` inverts the seed, folds bytes through the reflected NVMe CRC-64 table, and inverts the result.
100. `xxh64` hashes a byte slice with a seed. Streaming `Xxh64State` matches the one-shot result for any split.
101. `xxh32` hashes a byte slice with a 32-bit seed.
102. `xxhash` returns a word-sized hash. With `BITS_PER_LONG = 64` it matches `xxh64`.
103. `bitrev8`, `bitrev16`, and `bitrev32` reverse every bit. `bitrev8x4` reverses bits inside each byte.
104. `uf_find` path-halves to the root. `uf_union` attaches the lower-rank root under the higher-rank root.
105. `linear_range` maps selectors to stepped values and finds low, high, or clamped selectors.
106. `minmax_running_min` and `minmax_running_max` track the best three samples in a time window.
107. `ucs2_strscpy` always NUL-terminates a non-empty destination. UTF-8 conversion never splits a multi-byte character.
108. `base64_encode` writes no trailing NUL. `base64_decode` rejects leftover bits, stray padding, and the wrong alphabet.
109. `bsearch` walks the Linux pivot loop and returns the matching index, or `None` when the key is absent.
110. `pack` and `unpack` honor `QUIRK_LITTLE_ENDIAN`, `QUIRK_LSW32_IS_FIRST`, and `QUIRK_MSB_ON_THE_RIGHT`.
111. `glob_match` treats `?`, `*`, `[...]`, and `\` as metacharacters. A class is complemented by `!`.
112. `plist` keeps nodes sorted by ascending `prio`, FIFO within a bucket, with a ring of bucket heads.
113. `min_heap` keeps the root as the extreme element under `less`. Push fails when the heap is full.
114. `errseq_sample` of an unseen error is zero. A seen error bumps the counter on the next `errseq_set`.
115. `list_sort` is a stable mergesort. Equal elements keep their original order.
116. `sbitmap_get` allocates a free bit. `sbitmap_put` defers the clear until the word is searched again.
117. Bitfield masks must be a non-zero contiguous run of bits. `FIELD_FIT` rejects values whose high bits sit outside the field.
118. `find_closest` walks an ascending table and keeps the lower index on a tie. Empty tables return `None`.
119. Checked overflow helpers store the wrapped result. Size helpers saturate at `usize::MAX`.
120. Internet checksums are little-endian one's-complement sums. `csum_partial` keeps a 32-bit accumulator.
121. `ffs` and `fls` are 1-based and return 0 for zero. `get_count_order(0)` returns `-1`.
122. `kfifo` capacity is a power of two. `kfifo_put` returns 0 when the FIFO is full.
123. `refcount_t` saturates at `REFCOUNT_SATURATED` and stays there.
124. `rcuref_put` returns true only for the last reference. A dead counter rejects `rcuref_get`.
125. `DO_ONCE` runs its function once. `call_once` retries after a negative callback result.
126. `lockref_init` starts at 1. `lockref_put_return` returns `-1` when the count is not positive or the lock is held.
127. `siphash` is SipHash2-4. On 64-bit, `hsiphash` is SipHash1-3 truncated to 32 bits.
128. Interval-tree ranges are inclusive. Equal starts insert to the right.
129. SHA-1 digests are 20 bytes. `sha1_final` zeroizes the context.
130. SHA-224 digests are 28 bytes. SHA-256 digests are 32 bytes. Both use 64-byte blocks.
131. SHA-384 digests are 48 bytes. SHA-512 digests are 64 bytes. Both use 128-byte blocks.
132. SHA-3 uses Keccak-f[1600]. SHAKE can squeeze more than once.
133. BLAKE2s output is 1..=32 bytes. A keyed hash takes a key of 1..=32 bytes.
134. BLAKE2b output is 1..=64 bytes. A keyed hash takes a key of 1..=64 bytes.
135. MD5 digests are 16 bytes. `md5_final` zeroizes the context.
136. ChaCha blocks are 64 bytes. Linux allows 20 or 12 rounds.
137. Poly1305 keys are 32 bytes. Tags are 16 bytes. `poly1305_final` zeroizes the context.
138. ChaCha20-Poly1305 writes ciphertext followed by a 16-byte tag. Decrypt fails on a bad tag.
139. SM3 digests are 32 bytes. `sm3_final` zeroizes the context.
140. AES keys are 16, 24, or 32 bytes. Blocks are 16 bytes. ECB length is rounded down to a multiple of 16.
141. AES-CBC length is rounded down to a multiple of 16. The IV is updated to the last ciphertext block.
142. AES-CBC-CTS is the CS3 variant and needs at least 16 bytes.
143. AES-CTR uses a 128-bit big-endian counter. A partial final block still increments the counter.
144. AES-XCTR XORs a host-endian block counter into the first 8 IV bytes. The first call typically starts at 1.
145. AES-XTS keys are 32, 48, or 64 bytes. Length must be at least 16. Ciphertext stealing covers a partial final block.
146. GHASH uses NIST bit order. POLYVAL uses little-endian natural bit order. Both hash 16-byte blocks in GF(2^128).
147. AES-GCM nonces are 12 bytes. Tags are 4, 8, 12, 13, 14, 15, or 16 bytes. Decrypt clears the output on a bad tag.
148. AES-CCM nonces are 7 to 13 bytes. Tags are 4, 6, 8, 10, 12, 14, or 16 bytes. Lengths are fixed at init. Decrypt clears the output on a bad tag.
149. AES-CMAC and AES-XCBC-MAC produce 16-byte tags. A full final block uses K1; a partial final block is padded and uses K2. AES-CBC-MAC is the internal chaining used by CCM.
150. NH hashes one message unit of at most 1024 bytes. Length must be a multiple of 16. The output is 32 bytes.
151. ARC4 keys are 1 to 256 bytes. Encrypt and decrypt are the same XOR keystream. A zero-length crypt leaves the context unchanged.
152. Curve25519 keys are 32 bytes. The scalar is clamped. `curve25519` returns false when the shared point is all zero. `curve25519_generate_public` returns false for an all-zero secret.
153. DES keys are 8 bytes and DES3-EDE keys are 24 bytes. Blocks are 8 bytes. A weak DES key returns `ENOKEY` after the schedule is filled.
154. AES-CFB uses the encrypt key schedule. A partial final block is allowed. The next feedback block is the previous ciphertext.
155. `crypto_memneq` returns 0 when the compared bytes are equal and 1 otherwise. A 16-byte compare uses the dedicated path.
156. `crypto_xor` XORs `src` into `dst`. `crypto_xor_cpy` writes `src1 ^ src2` into `dst`. A zero length leaves the buffers unchanged.
157. `hash_algo_name` and `hash_digest_size` cover the 23 Linux hash algorithms. MD4 uses a 16-byte digest.
158. `gf128mul_lle` multiplies two GHASH-order field elements. Multiplying by `x` or `x^8` follows the Linux `lle`, `bbe`, and `ble` layouts.
159. `mldsa_verify` checks pure ML-DSA with an empty context. A bad length or malformed signature returns `EBADMSG`. A well-formed mismatch returns `EKEYREJECTED`.
160. `sw842_decompress` stops at the 842 END template and checks the following CRC. A short output buffer returns `ENOSPC`.
161. `lzo1x_decompress_safe` returns `LZO_E_OK` only when the EOF marker is reached and every input byte is consumed. The returned length is the bytes written, including on error.
162. `LZ4_decompress_safe` returns the number of bytes written, or a negative value when the block is malformed or the output buffer is too small.
163. `LZ4_compress_default` returns the compressed size, or 0 when the output buffer cannot hold the result.
164. `LZ4_compress_HC` uses compression level 9 by default and returns 0 when the output buffer cannot hold the result.
165. `lzo1x_1_compress` writes an LZO1X stream ending in the `0x11 0x00 0x00` marker. `lzorle1x_1_compress` prefixes the version-1 header.
166. `zlib_inflate` returns `Z_STREAM_END` after the last deflate block. A zlib wrapper also checks the Adler-32 trailer.
167. `zlib_deflate` with the default level writes a raw deflate stream when window bits are negative, and `Z_FINISH` returns `Z_STREAM_END` after the last block.
168. `xz_dec_run` returns `XZ_STREAM_END` after the stream footer. A bad magic returns `XZ_FORMAT_ERROR`. CRC32, CRC64, and SHA-256 checks are verified, and the x86, PowerPC, ARM, ARM-Thumb, SPARC, ARM64, and RISC-V BCJ filters are applied.
169. `zstd_decompress` returns the decompressed size. A bad magic is an error, and a frame checksum is the low 32 bits of `xxh64`.
170. `zstd_decompress_using_dict` decodes a frame whose dictionary id matches the supplied dictionary. `zstd_decompress_stream` returns 0 after a frame is fully flushed.

## External Integrations & Data Stores

- Semantic oracle: local Linux 7.4.0 tree at `D:\-dev\_mega-bench-tmp\linux`. Not vendored.

## Decision History

Significant architectural choices are recorded in [`docs/decisions/`](./decisions/0000-template.md).
