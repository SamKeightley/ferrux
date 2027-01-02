// SPDX-License-Identifier: GPL-2.0-only

use ferrux_soc::clk::ClkTree;
use ferrux_types::Errno;

#[test]
fn rate_propagation_mux_and_divider_changes() {
    let mut tree = ClkTree::new();
    let osc_low = tree.add_fixed_rate(b"osc_24m", 24_000_000).unwrap_or(0);
    let pll_fast = tree.add_fixed_rate(b"pll_600m", 600_000_000).unwrap_or(0);
    let cpu_mux = tree
        .add_mux(b"cpu_mux", &[osc_low, pll_fast], 0)
        .unwrap_or(0);
    let cpu_div = tree.add_divider(b"cpu_div", cpu_mux, 2).unwrap_or(0);
    let cpu_gate = tree.add_gate(b"cpu_gate", cpu_div).unwrap_or(0);

    // Initially osc_24m / 2 = 12 MHz
    assert_eq!(tree.recalc_rate(cpu_gate), Ok(12_000_000));

    // Switch mux to pll_600m -> 600 MHz / 2 = 300 MHz
    assert_eq!(tree.set_mux_parent(cpu_mux, 1), Ok(()));
    assert_eq!(tree.recalc_rate(cpu_gate), Ok(300_000_000));

    // Change divider to 6 -> 100 MHz
    assert_eq!(tree.set_divider(cpu_div, 6), Ok(()));
    assert_eq!(tree.recalc_rate(cpu_gate), Ok(100_000_000));

    // Invalid divider (0), invalid mux index, wrong node kind -> EINVAL
    assert_eq!(tree.set_divider(cpu_div, 0), Err(Errno::Einval));
    assert_eq!(tree.set_divider(cpu_gate, 2), Err(Errno::Einval));
    assert_eq!(tree.set_mux_parent(cpu_mux, 2), Err(Errno::Einval));
    assert_eq!(tree.add_divider(b"bad_div", osc_low, 0), Err(Errno::Einval));
    assert_eq!(tree.add_mux(b"empty_mux", &[], 0), Err(Errno::Einval));
    assert!(tree.verify_invariants());
}

#[test]
fn refcounted_parent_gating_and_mux_handoff() {
    let mut tree = ClkTree::new();
    let p0 = tree.add_fixed_rate(b"p0", 10_000_000).unwrap_or(0);
    let p1 = tree.add_fixed_rate(b"p1", 20_000_000).unwrap_or(0);
    let mux = tree.add_mux(b"mux", &[p0, p1], 0).unwrap_or(0);
    let g_a = tree.add_gate(b"gate_a", mux).unwrap_or(0);
    let g_b = tree.add_gate(b"gate_b", mux).unwrap_or(0);

    assert_eq!(tree.is_enabled(p0), Ok(false));
    assert_eq!(tree.enable(g_a), Ok(()));
    assert_eq!(tree.enable(g_b), Ok(()));
    assert_eq!(tree.enable_count(mux), Ok(2));
    assert_eq!(tree.enable_count(p0), Ok(2));
    assert_eq!(tree.enable_count(p1), Ok(0));

    // Disabling one child leaves mux and parent active
    assert_eq!(tree.disable(g_a), Ok(()));
    assert_eq!(tree.is_enabled(mux), Ok(true));
    assert_eq!(tree.is_enabled(p0), Ok(true));

    // Disabling already-disabled gate returns EINVAL
    assert_eq!(tree.disable(g_a), Err(Errno::Einval));

    // Disabling last child gates mux and parent
    assert_eq!(tree.disable(g_b), Ok(()));
    assert_eq!(tree.enable_count(mux), Ok(0));
    assert_eq!(tree.enable_count(p0), Ok(0));

    assert!(tree.verify_invariants());
}

#[test]
fn cycle_rejection_and_hash_state_deterministic() {
    let mut tree = ClkTree::new();
    let root = tree.add_fixed_rate(b"root", 48_000_000).unwrap_or(0);
    let a = tree.add_gate(b"a", root).unwrap_or(0);
    let b = tree.add_divider(b"b", a, 2).unwrap_or(0);

    // Self-cycle and ancestor cycle rejected with EINVAL
    assert_eq!(tree.set_parent(a, a), Err(Errno::Einval));
    assert_eq!(tree.set_parent(a, b), Err(Errno::Einval));
    assert!(tree.verify_invariants());

    let run = || {
        let mut t = ClkTree::new();
        let r = t.add_fixed_rate(b"osc", 12_000_000).unwrap_or(0);
        let d = t.add_divider(b"div", r, 4).unwrap_or(0);
        let h0 = t.hash_state();
        let _ = t.enable(d);
        let _ = t.set_divider(d, 2);
        let h1 = t.hash_state();
        (h0, h1, t.recalc_rate(d))
    };

    let (a0, a1, ar) = run();
    let (b0, b1, br) = run();
    assert_eq!((a0, a1, ar), (b0, b1, br));
    assert_ne!(a0, a1);
    assert_eq!(ar, Ok(6_000_000));
}

#[test]
fn reparent_transfers_full_enable_count_not_just_one() -> Result<(), Errno> {
    let mut tree = ClkTree::new();
    let p0 = tree.add_fixed_rate(b"p0", 10_000_000)?;
    let p1 = tree.add_fixed_rate(b"p1", 20_000_000)?;
    let div = tree.add_divider(b"div", p0, 2)?;
    let mux = tree.add_mux(b"mux", &[p0, p1], 0)?;
    let c1 = tree.add_gate(b"c1", div)?;
    let c2 = tree.add_gate(b"c2", div)?;
    let c3 = tree.add_gate(b"c3", div)?;
    let m1 = tree.add_gate(b"m1", mux)?;
    let m2 = tree.add_gate(b"m2", mux)?;

    // Enable 3 children under div -> div=3, p0=3, p1=0.
    tree.enable(c1)?;
    tree.enable(c2)?;
    tree.enable(c3)?;
    assert_eq!(tree.enable_count(div), Ok(3));
    assert_eq!(tree.enable_count(p0), Ok(3));
    assert_eq!(tree.enable_count(p1), Ok(0));

    // Reparent div from p0 to p1: full count 3 transfers to p1, p0 drops to 0.
    tree.set_parent(div, p1)?;
    assert_eq!(tree.enable_count(p0), Ok(0));
    assert_eq!(tree.enable_count(p1), Ok(3));

    // Disabling all 3 children cleanly brings p1 back to 0 without underflow.
    tree.disable(c1)?;
    tree.disable(c2)?;
    tree.disable(c3)?;
    assert_eq!(tree.enable_count(div), Ok(0));
    assert_eq!(tree.enable_count(p1), Ok(0));

    // Same for set_mux_parent with enable_count == 2.
    tree.enable(m1)?;
    tree.enable(m2)?;
    assert_eq!(tree.enable_count(p0), Ok(2));
    assert_eq!(tree.enable_count(p1), Ok(0));
    tree.set_mux_parent(mux, 1)?;
    assert_eq!(tree.enable_count(p0), Ok(0));
    assert_eq!(tree.enable_count(p1), Ok(2));
    tree.disable(m1)?;
    tree.disable(m2)?;
    assert_eq!(tree.enable_count(p1), Ok(0));
    assert!(tree.verify_invariants());
    Ok(())
}
