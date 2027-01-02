// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_media_input::hid::{
    HID_MAX_COLLECTION_DEPTH, decode_short_item, iter_short_items, parse_report_descriptor,
};

const CASES: usize = 500;

const KEYBOARD_SEED: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05, 0x75, 0x01,
    0x05, 0x08, 0x81, 0x02, 0x91, 0x02, 0xC0,
];

const MOUSE_SEED: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x85, 0x01, 0x05, 0x09, 0x95, 0x03,
    0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x15, 0x81, 0x25, 0x7F,
    0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, 0xC0,
];

const PUSH_POP_SEED: &[u8] = &[
    0x75, 0x08, 0x95, 0x02, 0xA4, 0x75, 0x01, 0x95, 0x04, 0x81, 0x02, 0xB4, 0x81, 0x06,
];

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

#[test]
fn adversarial_hid_report_descriptors_never_panic() {
    let seeds: [&[u8]; 3] = [KEYBOARD_SEED, MOUSE_SEED, PUSH_POP_SEED];
    let mut rng = XorShift64::new(0x41D0_0000_0000_4B09);

    for case in 0..CASES {
        let desc = if (case & 7) == 7 {
            // Pure random bytes (including empty and long descriptors).
            let len = rng.next_usize(160);
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push(rng.next_byte());
            }
            raw
        } else {
            let base = seeds
                .get(rng.next_usize(seeds.len()))
                .copied()
                .unwrap_or(&[]);
            let mut v = base.to_vec();
            match case & 3 {
                0 => {
                    // Mutate 1..=6 bytes with arbitrary or HID-boundary prefix values.
                    let flips = rng.next_usize(6).saturating_add(1);
                    for _ in 0..flips {
                        if v.is_empty() {
                            break;
                        }
                        let off = rng.next_usize(v.len());
                        let b = match rng.next_u64() & 7 {
                            0 => 0xFE, // long item prefix
                            1 => 0xFF, // reserved tag
                            2 => 0xA1, // open collection
                            3 => 0xC0, // close collection
                            4 => 0xA4, // push
                            5 => 0xB4, // pop
                            _ => rng.next_byte(),
                        };
                        if let Some(slot) = v.get_mut(off) {
                            *slot = b;
                        }
                    }
                }
                1 => {
                    // Truncate at arbitrary byte offset.
                    let cut = rng.next_usize(v.len().saturating_add(1));
                    v.truncate(cut);
                }
                2 => {
                    // Inject extreme ReportSize / ReportCount / ReportId items.
                    let extra: &[u8] = match rng.next_u64() & 3 {
                        0 => &[0x77, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x02],
                        1 => &[0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x02],
                        2 => &[0x85, 0x00, 0x81, 0x02],
                        _ => &[0xA4, 0xA4, 0xA4, 0xA4, 0xA4, 0xB4, 0xB4, 0xB4, 0xB4, 0xB4],
                    };
                    v.extend_from_slice(extra);
                }
                _ => {
                    // Append random trailing bytes.
                    let extra = rng.next_usize(32).saturating_add(1);
                    for _ in 0..extra {
                        v.push(rng.next_byte());
                    }
                }
            }
            v
        };

        let _ = decode_short_item(&desc);
        let mut iter = iter_short_items(&desc);
        let mut steps = 0usize;
        for item in &mut iter {
            steps = steps.saturating_add(1);
            assert!(steps <= 512, "HID short-item iterator failed to terminate");
            let _ = item.data_signed();
            let _ = item.report_flags();
        }

        if let Ok(summary) = parse_report_descriptor(&desc) {
            assert!(summary.max_collection_depth <= HID_MAX_COLLECTION_DEPTH);
            let _ = summary.input_byte_len();
            let _ = summary.output_byte_len();
            let _ = summary.feature_byte_len();
            let _ = summary.hash_state();
        }
    }
}
