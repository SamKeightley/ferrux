// SPDX-License-Identifier: Zlib
//! Deflate Huffman trees matching Linux `lib/zlib_deflate/deftree.c`.

use crate::bitrev::bitrev32;

pub const L_CODES: usize = 286;
pub const D_CODES: usize = 30;
pub const BL_CODES: usize = 19;
pub const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const LITERALS: usize = 256;
const LENGTH_CODES: usize = 29;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const STORED_BLOCK: i32 = 0;
const STATIC_TREES: i32 = 1;
const DYN_TREES: i32 = 2;

const EXTRA_LBITS: [i32; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [i32; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BLBITS: [i32; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// One Huffman node. Frequency and code share the first field in C; both are kept.
#[derive(Clone, Copy, Debug, Default)]
pub struct CtData {
    pub freq: u16,
    pub code: u16,
    pub dad: u16,
    pub len: u16,
}

/// Static tables built once for every deflate stream.
pub struct StaticTrees {
    pub ltree: [CtData; L_CODES + 2],
    pub dtree: [CtData; D_CODES],
    dist_code: [u8; 512],
    length_code: [u8; MAX_MATCH - MIN_MATCH + 1],
    base_length: [i32; LENGTH_CODES],
    base_dist: [i32; D_CODES],
}

impl core::fmt::Debug for StaticTrees {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticTrees").finish_non_exhaustive()
    }
}

impl StaticTrees {
    pub fn new() -> Self {
        let mut trees = Self {
            ltree: [CtData::default(); L_CODES + 2],
            dtree: [CtData::default(); D_CODES],
            dist_code: [0; 512],
            length_code: [0; MAX_MATCH - MIN_MATCH + 1],
            base_length: [0; LENGTH_CODES],
            base_dist: [0; D_CODES],
        };
        let mut length = 0usize;
        for code in 0..LENGTH_CODES - 1 {
            trees.base_length[code] = length as i32;
            for _ in 0..(1 << EXTRA_LBITS[code]) {
                trees.length_code[length] = code as u8;
                length += 1;
            }
        }
        trees.length_code[length - 1] = (LENGTH_CODES - 1) as u8;

        let mut dist = 0usize;
        for code in 0..16 {
            trees.base_dist[code] = dist as i32;
            for _ in 0..(1 << EXTRA_DBITS[code]) {
                trees.dist_code[dist] = code as u8;
                dist += 1;
            }
        }
        dist >>= 7;
        for code in 16..D_CODES {
            trees.base_dist[code] = (dist << 7) as i32;
            for _ in 0..(1 << (EXTRA_DBITS[code] - 7)) {
                trees.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
        }

        let mut bl_count = [0u16; MAX_BITS + 1];
        let mut n = 0usize;
        while n <= 143 {
            trees.ltree[n].len = 8;
            bl_count[8] += 1;
            n += 1;
        }
        while n <= 255 {
            trees.ltree[n].len = 9;
            bl_count[9] += 1;
            n += 1;
        }
        while n <= 279 {
            trees.ltree[n].len = 7;
            bl_count[7] += 1;
            n += 1;
        }
        while n <= 287 {
            trees.ltree[n].len = 8;
            bl_count[8] += 1;
            n += 1;
        }
        gen_codes(&mut trees.ltree, L_CODES + 1, &bl_count);
        for (n, node) in trees.dtree.iter_mut().enumerate() {
            node.len = 5;
            node.code = (bitrev32(n as u32) >> (32 - 5)) as u16;
        }
        trees
    }

    fn d_code(&self, dist: usize) -> usize {
        if dist < 256 {
            usize::from(self.dist_code[dist])
        } else {
            usize::from(self.dist_code[256 + (dist >> 7)])
        }
    }
}

impl Default for StaticTrees {
    fn default() -> Self {
        Self::new()
    }
}

/// Mutable tree state owned by one deflate stream.
pub struct TreeState {
    pub dyn_ltree: [CtData; HEAP_SIZE],
    pub dyn_dtree: [CtData; 2 * D_CODES + 1],
    pub bl_tree: [CtData; 2 * BL_CODES + 1],
    pub l_max_code: i32,
    pub d_max_code: i32,
    pub bl_max_code: i32,
    pub bl_count: [u16; MAX_BITS + 1],
    pub heap: [i32; HEAP_SIZE],
    pub heap_len: i32,
    pub heap_max: i32,
    pub depth: [u8; HEAP_SIZE],
    pub l_buf: [u8; 16384],
    pub d_buf: [u16; 16384],
    pub lit_bufsize: u32,
    pub last_lit: u32,
    pub opt_len: u32,
    pub static_len: u32,
    pub compressed_len: u32,
    pub matches: u32,
    pub last_eob_len: i32,
    pub bi_buf: u16,
    pub bi_valid: i32,
    pub pending: [u8; 65536],
    pub pending_len: usize,
    pub pending_out: usize,
    pub pending_size: usize,
}

impl core::fmt::Debug for TreeState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TreeState")
            .field("last_lit", &self.last_lit)
            .field("pending_len", &self.pending_len)
            .field("pending_out", &self.pending_out)
            .finish_non_exhaustive()
    }
}

impl TreeState {
    pub fn new() -> Self {
        Self {
            dyn_ltree: [CtData::default(); HEAP_SIZE],
            dyn_dtree: [CtData::default(); 2 * D_CODES + 1],
            bl_tree: [CtData::default(); 2 * BL_CODES + 1],
            l_max_code: 0,
            d_max_code: 0,
            bl_max_code: 0,
            bl_count: [0; MAX_BITS + 1],
            heap: [0; HEAP_SIZE],
            heap_len: 0,
            heap_max: 0,
            depth: [0; HEAP_SIZE],
            l_buf: [0; 16384],
            d_buf: [0; 16384],
            lit_bufsize: 0,
            last_lit: 0,
            opt_len: 0,
            static_len: 0,
            compressed_len: 0,
            matches: 0,
            last_eob_len: 8,
            bi_buf: 0,
            bi_valid: 0,
            pending: [0; 65536],
            pending_len: 0,
            pending_out: 0,
            pending_size: 0,
        }
    }

    pub fn init(&mut self) {
        self.compressed_len = 0;
        self.bi_buf = 0;
        self.bi_valid = 0;
        self.last_eob_len = 8;
        self.init_block();
    }
}

impl TreeState {
    fn init_block(&mut self) {
        for node in &mut self.dyn_ltree[..L_CODES] {
            node.freq = 0;
        }
        for node in &mut self.dyn_dtree[..D_CODES] {
            node.freq = 0;
        }
        for node in &mut self.bl_tree[..BL_CODES] {
            node.freq = 0;
        }
        self.dyn_ltree[END_BLOCK].freq = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.last_lit = 0;
        self.matches = 0;
    }

    fn put_byte(&mut self, byte: u8) {
        self.pending[self.pending_len] = byte;
        self.pending_len += 1;
    }

    fn put_short(&mut self, value: u16) {
        self.put_byte((value & 0xff) as u8);
        self.put_byte((value >> 8) as u8);
    }

    pub fn send_bits(&mut self, value: i32, length: i32) {
        let buf_size = 16;
        if self.bi_valid > buf_size - length {
            self.bi_buf |= ((value as u32) << self.bi_valid) as u16;
            let bits = self.bi_buf;
            self.put_short(bits);
            self.bi_buf = ((value as u32) >> (buf_size - self.bi_valid)) as u16;
            self.bi_valid += length - buf_size;
        } else {
            self.bi_buf |= ((value as u32) << self.bi_valid) as u16;
            self.bi_valid += length;
        }
    }

    fn send_code(&mut self, code: usize, tree: &[CtData]) {
        self.send_bits(i32::from(tree[code].code), i32::from(tree[code].len));
    }

    pub fn bi_flush(&mut self) {
        if self.bi_valid == 16 {
            let bits = self.bi_buf;
            self.put_short(bits);
            self.bi_buf = 0;
            self.bi_valid = 0;
        } else if self.bi_valid >= 8 {
            self.put_byte(self.bi_buf as u8);
            self.bi_buf >>= 8;
            self.bi_valid -= 8;
        }
    }

    pub fn bi_windup(&mut self) {
        if self.bi_valid > 8 {
            let bits = self.bi_buf;
            self.put_short(bits);
        } else if self.bi_valid > 0 {
            self.put_byte(self.bi_buf as u8);
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    pub fn tally(
        &mut self,
        dist: u32,
        lc: u32,
        statics: &StaticTrees,
        level: i32,
        strstart: u32,
        block_start: i64,
    ) -> bool {
        self.d_buf[self.last_lit as usize] = dist as u16;
        self.l_buf[self.last_lit as usize] = lc as u8;
        self.last_lit += 1;
        if dist == 0 {
            self.dyn_ltree[lc as usize].freq += 1;
        } else {
            self.matches += 1;
            let dist = dist - 1;
            self.dyn_ltree[usize::from(statics.length_code[lc as usize]) + LITERALS + 1].freq += 1;
            self.dyn_dtree[statics.d_code(dist as usize)].freq += 1;
        }
        if self.last_lit & 0xfff == 0 && level > 2 {
            let mut out_length = self.last_lit * 8;
            let in_length = (i64::from(strstart) - block_start) as u32;
            for dcode in 0..D_CODES {
                out_length +=
                    u32::from(self.dyn_dtree[dcode].freq) * (5 + EXTRA_DBITS[dcode] as u32);
            }
            out_length >>= 3;
            if self.matches < self.last_lit / 2 && out_length < in_length / 2 {
                return true;
            }
        }
        self.last_lit == self.lit_bufsize - 1
    }

    pub fn flush_block(
        &mut self,
        buf: Option<&[u8]>,
        stored_len: u32,
        eof: bool,
        statics: &StaticTrees,
        level: i32,
        data_type: &mut u8,
    ) {
        let mut max_blindex = 0i32;
        let (opt_lenb, static_lenb) = if level > 0 {
            if *data_type == 2 {
                *data_type = set_data_type(&self.dyn_ltree);
            }
            build_tree(self, TreeKind::Lit, statics);
            build_tree(self, TreeKind::Dist, statics);
            max_blindex = build_bl_tree(self, statics);
            let mut opt = (self.opt_len + 3 + 7) >> 3;
            let stat = (self.static_len + 3 + 7) >> 3;
            if stat <= opt {
                opt = stat;
            }
            (opt, stat)
        } else {
            (stored_len + 5, stored_len + 5)
        };

        if stored_len + 4 <= opt_lenb && buf.is_some() {
            self.stored_block(buf.unwrap_or(&[]), stored_len, eof);
        } else if static_lenb == opt_lenb {
            self.send_bits((STATIC_TREES << 1) + i32::from(eof), 3);
            self.compress_block(&statics.ltree, &statics.dtree, statics);
            self.compressed_len += 3 + self.static_len;
        } else {
            self.send_bits((DYN_TREES << 1) + i32::from(eof), 3);
            send_all_trees(
                self,
                self.l_max_code + 1,
                self.d_max_code + 1,
                max_blindex + 1,
            );
            let ltree = self.dyn_ltree;
            let dtree = self.dyn_dtree;
            self.compress_block(&ltree, &dtree, statics);
            self.compressed_len += 3 + self.opt_len;
        }
        self.init_block();
        if eof {
            self.bi_windup();
            self.compressed_len += 7;
        }
    }

    pub fn stored_block(&mut self, buf: &[u8], stored_len: u32, eof: bool) {
        self.send_bits((STORED_BLOCK << 1) + i32::from(eof), 3);
        self.compressed_len = (self.compressed_len + 3 + 7) & !7;
        self.compressed_len += (stored_len + 4) << 3;
        self.copy_block(buf, stored_len as usize, true);
    }

    pub fn stored_type_only(&mut self) {
        self.send_bits(STORED_BLOCK << 1, 3);
        self.bi_windup();
        self.compressed_len = (self.compressed_len + 3) & !7;
    }

    pub fn align(&mut self, statics: &StaticTrees) {
        self.send_bits(STATIC_TREES << 1, 3);
        self.send_code(END_BLOCK, &statics.ltree);
        self.compressed_len += 10;
        self.bi_flush();
        if 1 + self.last_eob_len + 10 - self.bi_valid < 9 {
            self.send_bits(STATIC_TREES << 1, 3);
            self.send_code(END_BLOCK, &statics.ltree);
            self.compressed_len += 10;
            self.bi_flush();
        }
        self.last_eob_len = 7;
    }

    fn copy_block(&mut self, buf: &[u8], len: usize, header: bool) {
        self.bi_windup();
        self.last_eob_len = 8;
        if header {
            self.put_short(len as u16);
            self.put_short(!(len as u16));
        }
        self.pending[self.pending_len..self.pending_len + len].copy_from_slice(&buf[..len]);
        self.pending_len += len;
    }

    fn compress_block(&mut self, ltree: &[CtData], dtree: &[CtData], statics: &StaticTrees) {
        let mut lx = 0usize;
        if self.last_lit != 0 {
            loop {
                let mut dist = u32::from(self.d_buf[lx]);
                let mut lc = i32::from(self.l_buf[lx]);
                lx += 1;
                if dist == 0 {
                    self.send_code(lc as usize, ltree);
                } else {
                    let code = usize::from(statics.length_code[lc as usize]);
                    self.send_code(code + LITERALS + 1, ltree);
                    let extra = EXTRA_LBITS[code];
                    if extra != 0 {
                        lc -= statics.base_length[code];
                        self.send_bits(lc, extra);
                    }
                    dist -= 1;
                    let code = statics.d_code(dist as usize);
                    self.send_code(code, dtree);
                    let extra = EXTRA_DBITS[code];
                    if extra != 0 {
                        dist -= statics.base_dist[code] as u32;
                        self.send_bits(dist as i32, extra);
                    }
                }
                if lx >= self.last_lit as usize {
                    break;
                }
            }
        }
        self.send_code(END_BLOCK, ltree);
        self.last_eob_len = i32::from(ltree[END_BLOCK].len);
    }
}

impl Default for TreeState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum TreeKind {
    Lit,
    Dist,
    BitLen,
}

fn smaller(tree: &[CtData], n: usize, m: usize, depth: &[u8]) -> bool {
    tree[n].freq < tree[m].freq || (tree[n].freq == tree[m].freq && depth[n] <= depth[m])
}

fn pqdownheap(state: &mut TreeState, kind: TreeKind, mut k: i32) {
    let v = state.heap[k as usize];
    let mut j = k << 1;
    while j <= state.heap_len {
        let tree = tree_of(state, kind);
        if j < state.heap_len
            && smaller(
                tree,
                state.heap[(j + 1) as usize] as usize,
                state.heap[j as usize] as usize,
                &state.depth,
            )
        {
            j += 1;
        }
        let tree = tree_of(state, kind);
        if smaller(
            tree,
            v as usize,
            state.heap[j as usize] as usize,
            &state.depth,
        ) {
            break;
        }
        state.heap[k as usize] = state.heap[j as usize];
        k = j;
        j <<= 1;
    }
    state.heap[k as usize] = v;
}

fn tree_of(state: &TreeState, kind: TreeKind) -> &[CtData] {
    match kind {
        TreeKind::Lit => &state.dyn_ltree,
        TreeKind::Dist => &state.dyn_dtree,
        TreeKind::BitLen => &state.bl_tree,
    }
}

fn tree_of_mut(state: &mut TreeState, kind: TreeKind) -> &mut [CtData] {
    match kind {
        TreeKind::Lit => &mut state.dyn_ltree,
        TreeKind::Dist => &mut state.dyn_dtree,
        TreeKind::BitLen => &mut state.bl_tree,
    }
}

fn gen_codes(tree: &mut [CtData], max_code: usize, bl_count: &[u16]) {
    let mut next_code = [0u32; MAX_BITS + 1];
    let mut code = 0u32;
    for bits in 1..=MAX_BITS {
        code = (code + u32::from(bl_count[bits - 1])) << 1;
        next_code[bits] = code;
    }
    for node in tree.iter_mut().take(max_code + 1) {
        let len = node.len;
        if len == 0 {
            continue;
        }
        node.code = (bitrev32(next_code[len as usize]) >> (32 - len)) as u16;
        next_code[len as usize] += 1;
    }
}

fn build_tree(state: &mut TreeState, kind: TreeKind, statics: &StaticTrees) {
    let (elems, stree, extra, extra_base, max_length) = match kind {
        TreeKind::Lit => (
            L_CODES,
            Some(&statics.ltree[..]),
            &EXTRA_LBITS[..],
            (LITERALS + 1) as i32,
            MAX_BITS as i32,
        ),
        TreeKind::Dist => (
            D_CODES,
            Some(&statics.dtree[..]),
            &EXTRA_DBITS[..],
            0,
            MAX_BITS as i32,
        ),
        TreeKind::BitLen => (BL_CODES, None, &EXTRA_BLBITS[..], 0, MAX_BL_BITS as i32),
    };
    state.heap_len = 0;
    state.heap_max = HEAP_SIZE as i32;
    let mut max_code = -1i32;
    for n in 0..elems {
        if tree_of(state, kind)[n].freq != 0 {
            state.heap_len += 1;
            state.heap[state.heap_len as usize] = n as i32;
            max_code = n as i32;
            state.depth[n] = 0;
        } else {
            tree_of_mut(state, kind)[n].len = 0;
        }
    }
    while state.heap_len < 2 {
        state.heap_len += 1;
        let node = if max_code < 2 {
            max_code += 1;
            max_code
        } else {
            0
        };
        state.heap[state.heap_len as usize] = node;
        tree_of_mut(state, kind)[node as usize].freq = 1;
        state.depth[node as usize] = 0;
        state.opt_len = state.opt_len.wrapping_sub(1);
        if let Some(stree) = stree {
            state.static_len = state
                .static_len
                .wrapping_sub(u32::from(stree[node as usize].len));
        }
    }
    match kind {
        TreeKind::Lit => state.l_max_code = max_code,
        TreeKind::Dist => state.d_max_code = max_code,
        TreeKind::BitLen => state.bl_max_code = max_code,
    }
    let mut n = state.heap_len / 2;
    while n >= 1 {
        pqdownheap(state, kind, n);
        n -= 1;
    }
    let mut node = elems as i32;
    loop {
        let n = state.heap[1];
        state.heap[1] = state.heap[state.heap_len as usize];
        state.heap_len -= 1;
        pqdownheap(state, kind, 1);
        let m = state.heap[1];
        state.heap_max -= 1;
        state.heap[state.heap_max as usize] = n;
        state.heap_max -= 1;
        state.heap[state.heap_max as usize] = m;
        let freq = tree_of(state, kind)[n as usize].freq + tree_of(state, kind)[m as usize].freq;
        tree_of_mut(state, kind)[node as usize].freq = freq;
        state.depth[node as usize] = state.depth[n as usize]
            .max(state.depth[m as usize])
            .saturating_add(1);
        tree_of_mut(state, kind)[n as usize].dad = node as u16;
        tree_of_mut(state, kind)[m as usize].dad = node as u16;
        state.heap[1] = node;
        node += 1;
        pqdownheap(state, kind, 1);
        if state.heap_len < 2 {
            break;
        }
    }
    state.heap_max -= 1;
    state.heap[state.heap_max as usize] = state.heap[1];
    gen_bitlen(state, kind, stree, extra, extra_base, max_length, max_code);
    let bl_count = state.bl_count;
    gen_codes(tree_of_mut(state, kind), max_code as usize, &bl_count);
}

fn gen_bitlen(
    state: &mut TreeState,
    kind: TreeKind,
    stree: Option<&[CtData]>,
    extra: &[i32],
    base: i32,
    max_length: i32,
    max_code: i32,
) {
    state.bl_count = [0; MAX_BITS + 1];
    let root = state.heap[state.heap_max as usize] as usize;
    tree_of_mut(state, kind)[root].len = 0;
    let mut overflow = 0i32;
    let mut h = state.heap_max + 1;
    while h < HEAP_SIZE as i32 {
        let n = state.heap[h as usize] as usize;
        let dad = usize::from(tree_of(state, kind)[n].dad);
        let mut bits = i32::from(tree_of(state, kind)[dad].len) + 1;
        if bits > max_length {
            bits = max_length;
            overflow += 1;
        }
        tree_of_mut(state, kind)[n].len = bits as u16;
        if (n as i32) <= max_code {
            state.bl_count[bits as usize] += 1;
            let mut xbits = 0i32;
            if n as i32 >= base {
                xbits = extra[n - base as usize];
            }
            let freq = u32::from(tree_of(state, kind)[n].freq);
            state.opt_len = state
                .opt_len
                .wrapping_add(freq.wrapping_mul(bits as u32 + xbits as u32));
            if let Some(stree) = stree {
                state.static_len = state
                    .static_len
                    .wrapping_add(freq.wrapping_mul(u32::from(stree[n].len) + xbits as u32));
            }
        }
        h += 1;
    }
    if overflow == 0 {
        return;
    }
    loop {
        let mut bits = max_length - 1;
        while state.bl_count[bits as usize] == 0 {
            bits -= 1;
        }
        state.bl_count[bits as usize] -= 1;
        state.bl_count[(bits + 1) as usize] += 2;
        state.bl_count[max_length as usize] -= 1;
        overflow -= 2;
        if overflow <= 0 {
            break;
        }
    }
    let mut bits = max_length;
    while bits != 0 {
        let mut n = state.bl_count[bits as usize];
        while n != 0 {
            h -= 1;
            let m = state.heap[h as usize];
            if m <= max_code {
                if i32::from(tree_of(state, kind)[m as usize].len) != bits {
                    let old = i32::from(tree_of(state, kind)[m as usize].len);
                    let freq = i32::from(tree_of(state, kind)[m as usize].freq);
                    state.opt_len = state.opt_len.wrapping_add(((bits - old) * freq) as u32);
                    tree_of_mut(state, kind)[m as usize].len = bits as u16;
                }
                n -= 1;
            }
        }
        bits -= 1;
    }
}

fn scan_tree(state: &mut TreeState, kind: TreeKind, max_code: i32) {
    let mut prevlen = -1i32;
    let mut nextlen = i32::from(tree_of(state, kind)[0].len);
    let mut count = 0i32;
    let mut max_count = 7i32;
    let mut min_count = 4i32;
    if nextlen == 0 {
        max_count = 138;
        min_count = 3;
    }
    tree_of_mut(state, kind)[(max_code + 1) as usize].len = 0xffff;
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = i32::from(tree_of(state, kind)[(n + 1) as usize].len);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        } else if count < min_count {
            state.bl_tree[curlen as usize].freq += count as u16;
        } else if curlen != 0 {
            if curlen != prevlen {
                state.bl_tree[curlen as usize].freq += 1;
            }
            state.bl_tree[REP_3_6].freq += 1;
        } else if count <= 10 {
            state.bl_tree[REPZ_3_10].freq += 1;
        } else {
            state.bl_tree[REPZ_11_138].freq += 1;
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

fn send_tree(state: &mut TreeState, kind: TreeKind, max_code: i32) {
    let mut prevlen = -1i32;
    let mut nextlen = i32::from(tree_of(state, kind)[0].len);
    let mut count = 0i32;
    let mut max_count = 7i32;
    let mut min_count = 4i32;
    if nextlen == 0 {
        max_count = 138;
        min_count = 3;
    }
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = i32::from(tree_of(state, kind)[(n + 1) as usize].len);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        } else if count < min_count {
            loop {
                let bl = state.bl_tree;
                state.send_code(curlen as usize, &bl);
                count -= 1;
                if count == 0 {
                    break;
                }
            }
        } else if curlen != 0 {
            if curlen != prevlen {
                let bl = state.bl_tree;
                state.send_code(curlen as usize, &bl);
                count -= 1;
            }
            let bl = state.bl_tree;
            state.send_code(REP_3_6, &bl);
            state.send_bits(count - 3, 2);
        } else if count <= 10 {
            let bl = state.bl_tree;
            state.send_code(REPZ_3_10, &bl);
            state.send_bits(count - 3, 3);
        } else {
            let bl = state.bl_tree;
            state.send_code(REPZ_11_138, &bl);
            state.send_bits(count - 11, 7);
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

fn build_bl_tree(state: &mut TreeState, statics: &StaticTrees) -> i32 {
    let lmax = state.l_max_code;
    let dmax = state.d_max_code;
    scan_tree(state, TreeKind::Lit, lmax);
    scan_tree(state, TreeKind::Dist, dmax);
    build_tree(state, TreeKind::BitLen, statics);
    let mut max_blindex = BL_CODES as i32 - 1;
    while max_blindex >= 3 {
        if state.bl_tree[BL_ORDER[max_blindex as usize]].len != 0 {
            break;
        }
        max_blindex -= 1;
    }
    state.opt_len += 3 * (max_blindex as u32 + 1) + 5 + 5 + 4;
    max_blindex
}

fn send_all_trees(state: &mut TreeState, lcodes: i32, dcodes: i32, blcodes: i32) {
    state.send_bits(lcodes - 257, 5);
    state.send_bits(dcodes - 1, 5);
    state.send_bits(blcodes - 4, 4);
    for rank in 0..blcodes {
        let len = i32::from(state.bl_tree[BL_ORDER[rank as usize]].len);
        state.send_bits(len, 3);
    }
    send_tree(state, TreeKind::Lit, lcodes - 1);
    send_tree(state, TreeKind::Dist, dcodes - 1);
}

fn set_data_type(tree: &[CtData]) -> u8 {
    let mut n = 0usize;
    let mut ascii = 0u32;
    let mut binary = 0u32;
    while n < 7 {
        binary += u32::from(tree[n].freq);
        n += 1;
    }
    while n < 128 {
        ascii += u32::from(tree[n].freq);
        n += 1;
    }
    while n < LITERALS {
        binary += u32::from(tree[n].freq);
        n += 1;
    }
    if binary > ascii >> 2 { 0 } else { 1 }
}
