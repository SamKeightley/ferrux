// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use ferrux_firmware::smbios::{
    SMBIOS_V2_LEN, SMBIOS_V3_LEN, SmbiosEntry, SmbiosIter, SmbiosV2Entry, SmbiosV3Entry,
    state_hash as smbios_state_hash,
};
use ferrux_firmware::tpm::eventlog::{
    EventLogIter, SHA1, SHA256, hash_state as eventlog_hash_state, parse_event2,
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

fn fix_checksum(buf: &mut [u8], off: usize) {
    let mut sum: u8 = 0;
    for (i, &b) in buf.iter().enumerate() {
        if i != off {
            sum = sum.wrapping_add(b);
        }
    }
    if let Some(slot) = buf.get_mut(off) {
        *slot = 0u8.wrapping_sub(sum);
    }
}

fn build_smbios_v2_seed() -> Vec<u8> {
    let mut ep = vec![0u8; SMBIOS_V2_LEN];
    if let Some(s) = ep.get_mut(0..4) {
        s.copy_from_slice(b"_SM_");
    }
    if let Some(b) = ep.get_mut(0x05) {
        *b = SMBIOS_V2_LEN as u8;
    }
    if let Some(b) = ep.get_mut(0x06) {
        *b = 2;
    }
    if let Some(b) = ep.get_mut(0x07) {
        *b = 8;
    }
    if let Some(s) = ep.get_mut(0x10..0x15) {
        s.copy_from_slice(b"_DMI_");
    }
    if let Some(s) = ep.get_mut(0x16..0x18) {
        s.copy_from_slice(&64u16.to_le_bytes());
    }
    if let Some(dmi) = ep.get_mut(0x10..0x1F) {
        fix_checksum(dmi, 0x05);
    }
    fix_checksum(&mut ep, 0x04);
    ep
}

fn build_smbios_v3_seed() -> Vec<u8> {
    let mut ep = vec![0u8; SMBIOS_V3_LEN];
    if let Some(s) = ep.get_mut(0..5) {
        s.copy_from_slice(b"_SM3_");
    }
    if let Some(b) = ep.get_mut(0x06) {
        *b = SMBIOS_V3_LEN as u8;
    }
    if let Some(b) = ep.get_mut(0x07) {
        *b = 3;
    }
    if let Some(b) = ep.get_mut(0x08) {
        *b = 4;
    }
    if let Some(s) = ep.get_mut(0x0C..0x10) {
        s.copy_from_slice(&256u32.to_le_bytes());
    }
    fix_checksum(&mut ep, 0x05);
    ep
}

fn build_smbios_table_seed() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&[0, 6, 0x01, 0x00, 1, 2]);
    t.extend_from_slice(b"Ferrux\0BIOS\0\0");
    t.extend_from_slice(&[1, 8, 0x02, 0x00, 1, 0, 0, 0]);
    t.extend_from_slice(b"Vendor\0\0");
    t.extend_from_slice(&[127, 4, 0x03, 0x00, 0, 0]);
    t
}

fn build_eventlog_seed() -> Vec<u8> {
    let mut log = Vec::new();
    // Event 1: SHA256
    log.extend_from_slice(&0u32.to_le_bytes());
    log.extend_from_slice(&8u32.to_le_bytes());
    log.extend_from_slice(&1u32.to_le_bytes());
    log.extend_from_slice(&SHA256.to_le_bytes());
    log.extend_from_slice(&[0x22u8; 32]);
    log.extend_from_slice(&5u32.to_le_bytes());
    log.extend_from_slice(b"cr-tm");
    // Event 2: SHA1 + SHA256
    log.extend_from_slice(&7u32.to_le_bytes());
    log.extend_from_slice(&0x8000_0001u32.to_le_bytes());
    log.extend_from_slice(&2u32.to_le_bytes());
    log.extend_from_slice(&SHA1.to_le_bytes());
    log.extend_from_slice(&[0x11u8; 20]);
    log.extend_from_slice(&SHA256.to_le_bytes());
    log.extend_from_slice(&[0x33u8; 32]);
    log.extend_from_slice(&4u32.to_le_bytes());
    log.extend_from_slice(b"boot");
    log
}

fn mutate(rng: &mut XorShift64, seed: &[u8], case: usize) -> Vec<u8> {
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
                let off = rng.next_usize(v.len());
                if let Some(slot) = v.get_mut(off) {
                    *slot ^= rng.next_byte();
                }
            }
        }
        1 => {
            let cut = rng.next_usize(v.len().saturating_add(1));
            v.truncate(cut);
        }
        2 => {
            let flips = rng.next_usize(4).saturating_add(1);
            for _ in 0..flips {
                if v.is_empty() {
                    break;
                }
                let off = rng.next_usize(v.len());
                if let Some(slot) = v.get_mut(off) {
                    *slot = match rng.next_u64() & 3 {
                        0 => 0x00,
                        1 => 0xFF,
                        2 => 127,
                        _ => rng.next_byte(),
                    };
                }
            }
        }
        _ => {
            let extra = rng.next_usize(48).saturating_add(1);
            for _ in 0..extra {
                v.push(rng.next_byte());
            }
        }
    }
    v
}

#[test]
fn adversarial_smbios_and_tpm_eventlog_parsers_never_panic() {
    let v2_seed = build_smbios_v2_seed();
    let v3_seed = build_smbios_v3_seed();
    let table_seed = build_smbios_table_seed();
    let log_seed = build_eventlog_seed();

    let mut rng = XorShift64::new(0xF184_0000_0000_4B08);

    for case in 0..CASES {
        // SMBIOS V2 entry point (repair checksums on 1/4 cases to probe deeper checks).
        let mut v2 = mutate(&mut rng, &v2_seed, case);
        if (case & 3) == 2 && v2.len() >= SMBIOS_V2_LEN {
            if let Some(dmi) = v2.get_mut(0x10..0x1F) {
                fix_checksum(dmi, 0x05);
            }
            fix_checksum(&mut v2, 0x04);
        }
        let _ = SmbiosV2Entry::parse(&v2);
        let _ = SmbiosEntry::parse(&v2);

        // SMBIOS V3 entry point.
        let mut v3 = mutate(&mut rng, &v3_seed, case);
        if (case & 3) == 2 && v3.len() >= SMBIOS_V3_LEN {
            fix_checksum(&mut v3, 0x05);
        }
        let _ = SmbiosV3Entry::parse(&v3);
        let _ = SmbiosEntry::parse(&v3);

        // SMBIOS structure table stream.
        let table = mutate(&mut rng, &table_seed, case);
        let mut steps = 0usize;
        for item in SmbiosIter::new(&table) {
            steps = steps.saturating_add(1);
            assert!(steps <= 256, "SmbiosIter failed to terminate");
            match item {
                Ok(s) => {
                    for idx in 0..=4 {
                        let _ = s.get_string(idx);
                    }
                }
                Err(_) => break,
            }
        }
        let _ = smbios_state_hash(&table);

        // TPM2 eventlog stream.
        let log = mutate(&mut rng, &log_seed, case);
        let _ = parse_event2(&log);
        let mut ev_steps = 0usize;
        for item in EventLogIter::new(&log) {
            ev_steps = ev_steps.saturating_add(1);
            assert!(ev_steps <= 256, "EventLogIter failed to terminate");
            match item {
                Ok(ev) => {
                    let mut d_steps = 0usize;
                    for d in ev.digests() {
                        d_steps = d_steps.saturating_add(1);
                        assert!(d_steps <= 128, "DigestIter failed to terminate");
                        if d.is_err() {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = eventlog_hash_state(&log);
    }
}
