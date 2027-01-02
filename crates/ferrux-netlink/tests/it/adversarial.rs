// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_netlink::{
    NLA_F_NESTED, NLM_F_ACK, NLM_F_REQUEST, NLMSG_MIN_TYPE, NlAttrBuilder, NlAttrIter, NlErrorMsg,
    NlMsgBuilder, NlMsgHdr, NlMsgIter,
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

fn build_seed_attr_stream() -> Vec<u8> {
    let mut buf = [0u8; 128];
    let mut b = NlAttrBuilder::new(&mut buf);
    let _ = b.write_u32(1, 0xDEAD_BEEF);
    let _ = b.write_attr(2, 0, b"eth0");
    let _ = b.write_nested(3, |child| {
        let _ = child.write_u32(10, 7)?;
        let _ = child.write_attr(11, NLA_F_NESTED, b"\x04\x00\x01\x00")?;
        Ok(())
    });
    b.finish().to_vec()
}

fn build_seed_msg_stream(attr_payload: &[u8]) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let orig =
        NlMsgHdr::new(NLMSG_MIN_TYPE, NLM_F_REQUEST | NLM_F_ACK, 1, 42, 4).unwrap_or_default();
    let mut b = NlMsgBuilder::new(&mut buf);
    let _ = b.write_msg(NLMSG_MIN_TYPE, NLM_F_REQUEST, 1, 42, attr_payload);
    let _ = b.write_noop(2, 42);
    let _ = b.write_ack(3, 42, orig);
    let _ = b.write_done(4, 42, 0);
    b.finish().to_vec()
}

fn drain_attrs_bounded(bytes: &[u8], depth: usize) {
    if depth == 0 {
        return;
    }
    let mut iter = NlAttrIter::new(bytes);
    let mut steps = 0usize;
    while let Some(item) = iter.next() {
        steps = steps.saturating_add(1);
        assert!(steps <= 256, "NlAttrIter failed to terminate cleanly");
        match item {
            Ok(attr) => {
                if attr.is_nested()
                    && let Ok(nested) = attr.nested_iter()
                {
                    drain_attrs_bounded(nested.remaining(), depth.saturating_sub(1));
                }
            }
            Err(_) => {
                assert!(iter.next().is_none());
                break;
            }
        }
    }
}

fn mutate_buffer(rng: &mut XorShift64, seed: &[u8], case: usize) -> Vec<u8> {
    if (case & 7) == 7 {
        let len = rng.next_usize(192);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            raw.push(rng.next_byte());
        }
        return raw;
    }
    let mut v = seed.to_vec();
    match case & 3 {
        0 => {
            let flips = rng.next_usize(8).saturating_add(1);
            for _ in 0..flips {
                if v.is_empty() {
                    break;
                }
                let idx = rng.next_usize(v.len());
                if let Some(slot) = v.get_mut(idx) {
                    *slot ^= rng.next_byte();
                }
            }
        }
        1 => {
            // Unaligned truncation.
            let cut = rng.next_usize(v.len().saturating_add(1));
            v.truncate(cut);
        }
        2 => {
            // Boundary length injection (0, 1, 3, 4, 15, 16, u16::MAX, u32::MAX).
            let edges = [0u16, 1, 3, 4, 15, 16, u16::MAX];
            if v.len() >= 4 {
                let off = rng.next_usize(v.len().saturating_sub(3));
                let val = edges.get(rng.next_usize(edges.len())).copied().unwrap_or(0);
                if let Some(dst) = v.get_mut(off..off.saturating_add(2)) {
                    dst.copy_from_slice(&val.to_le_bytes());
                }
            }
        }
        _ => {
            // Unaligned prefix / suffix shift.
            let prefix = rng.next_usize(5);
            let mut shifted = Vec::with_capacity(prefix.saturating_add(v.len()));
            for _ in 0..prefix {
                shifted.push(rng.next_byte());
            }
            shifted.extend_from_slice(&v);
            v = shifted;
        }
    }
    v
}

#[test]
fn adversarial_netlink_msg_and_attr_iterators_never_panic() {
    let attr_seed = build_seed_attr_stream();
    let msg_seed = build_seed_msg_stream(&attr_seed);
    let mut rng = XorShift64::new(0x0E71_1000_0000_4B04);

    for case in 0..CASES {
        let msg_buf = mutate_buffer(&mut rng, &msg_seed, case);
        let mut iter = NlMsgIter::new(&msg_buf);
        let mut steps = 0usize;
        while let Some(item) = iter.next() {
            steps = steps.saturating_add(1);
            assert!(steps <= 256, "NlMsgIter failed to terminate cleanly");
            match item {
                Ok((hdr, payload)) => {
                    assert!(hdr.payload_len().is_ok());
                    let _ = hdr.aligned_len();
                    let _ = NlErrorMsg::decode(payload);
                    drain_attrs_bounded(payload, 3);
                }
                Err(_) => {
                    assert!(iter.next().is_none());
                    break;
                }
            }
        }

        let attr_buf = mutate_buffer(&mut rng, &attr_seed, case);
        drain_attrs_bounded(&attr_buf, 4);
    }
}
