use ferrux_types::{Errno, Pid};

/// Minimum valid Linux nice value (highest CFS/EEVDF priority).
pub const NICE_MIN: i8 = -20;

/// Maximum valid Linux nice value (lowest CFS/EEVDF priority).
pub const NICE_MAX: i8 = 19;

/// Total number of nice levels (`-20..=19`).
pub const NICE_LEVELS: usize = 40;

/// Canonical Linux weight for nice level 0 (`NICE_0_LOAD`).
pub const NICE_0_LOAD: u64 = 1024;

/// Default EEVDF base request slice (`3 ms`).
pub const DEFAULT_BASE_SLICE_NS: u64 = 3_000_000;

/// Default CFS wakeup preemption granularity (`1 ms`).
pub const DEFAULT_WAKEUP_GRANULARITY_NS: u64 = 1_000_000;

/// Canonical Linux `sched_prio_to_weight[40]` table (`kernel/sched/core.c`).
/// Indexed by `(nice - NICE_MIN) as usize`.
pub const SCHED_PRIO_TO_WEIGHT: [u64; NICE_LEVELS] = [
    /* -20 */ 88_761, 71_755, 56_483, 46_273, 36_291, /* -15 */ 29_154, 23_254, 18_705,
    14_949, 11_916, /* -10 */ 9_548, 7_620, 6_100, 4_904, 3_906, /*  -5 */ 3_121, 2_501,
    1_991, 1_586, 1_277, /*   0 */ 1_024, 820, 655, 526, 423, /*   5 */ 335, 272, 215,
    172, 137, /*  10 */ 110, 87, 70, 56, 45, /*  15 */ 36, 29, 23, 18, 15,
];

/// Canonical Linux `sched_prio_to_wmult[40]` table (`kernel/sched/core.c`).
/// Precomputed `2^32 / weight` inverse multipliers for fixed-point scaling.
pub const SCHED_PRIO_TO_WMULT: [u64; NICE_LEVELS] = [
    /* -20 */ 48_388,
    59_856,
    76_040,
    92_818,
    118_348,
    /* -15 */ 147_320,
    184_698,
    229_616,
    287_308,
    360_437,
    /* -10 */ 449_829,
    563_644,
    704_093,
    875_809,
    1_099_582,
    /*  -5 */ 1_376_151,
    1_717_300,
    2_157_191,
    2_708_050,
    3_363_326,
    /*   0 */ 4_194_304,
    5_237_765,
    6_557_202,
    8_165_337,
    10_153_587,
    /*   5 */ 12_820_798,
    15_790_321,
    19_976_592,
    24_970_740,
    31_350_126,
    /*  10 */ 39_045_157,
    49_367_440,
    61_356_676,
    76_695_844,
    95_443_717,
    /*  15 */ 119_304_647,
    148_102_320,
    186_737_708,
    238_609_294,
    286_331_153,
];

/// Configurable parameters governing CFS/EEVDF fairness and wakeup preemption.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FairPolicy {
    pub base_slice_ns: u64,
    pub wakeup_granularity_ns: u64,
    pub eevdf_enabled: bool,
}

impl Default for FairPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl FairPolicy {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base_slice_ns: DEFAULT_BASE_SLICE_NS,
            wakeup_granularity_ns: DEFAULT_WAKEUP_GRANULARITY_NS,
            eevdf_enabled: true,
        }
    }

    pub const fn validate(&self) -> Result<(), Errno> {
        if self.base_slice_ns == 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Reason why a waking task did or did not preempt the currently running task.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum WakeupPreemptReason {
    /// Current task retains the CPU.
    None,
    /// CPU was idle when the task woke up.
    IdleCpu,
    /// Woken task is EEVDF-eligible while current task is not.
    HigherEligibility,
    /// Woken task has a strictly earlier EEVDF virtual deadline.
    EarlierDeadline,
    /// Woken task's vruntime trails current by at least `wakeup_granularity_ns`.
    LowerVruntime,
    /// Both tasks are tied on primary key and woken task has the lower PID.
    LowerPidTieBreak,
}

/// Reason why the scheduler performed a context switch.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PreemptReason {
    Initial,
    Yield,
    Tick,
    Sleep,
    Exit,
    WakeupPreempt,
    Explicit,
}

/// Clamps an arbitrary `i8` nice value to `[NICE_MIN, NICE_MAX]`.
#[must_use]
pub const fn clamp_nice(nice: i8) -> i8 {
    if nice < NICE_MIN {
        NICE_MIN
    } else if nice > NICE_MAX {
        NICE_MAX
    } else {
        nice
    }
}

/// Validates that `nice` lies strictly within `[NICE_MIN, NICE_MAX]`.
pub const fn validate_nice(nice: i8) -> Result<i8, Errno> {
    if nice < NICE_MIN || nice > NICE_MAX {
        Err(Errno::Einval)
    } else {
        Ok(nice)
    }
}

/// Returns the canonical Linux CFS/EEVDF weight for `nice`.
/// Values outside `-20..=19` are safely clamped.
#[must_use]
pub const fn nice_to_weight(nice: i8) -> u64 {
    match clamp_nice(nice) {
        -20 => 88_761,
        -19 => 71_755,
        -18 => 56_483,
        -17 => 46_273,
        -16 => 36_291,
        -15 => 29_154,
        -14 => 23_254,
        -13 => 18_705,
        -12 => 14_949,
        -11 => 11_916,
        -10 => 9_548,
        -9 => 7_620,
        -8 => 6_100,
        -7 => 4_904,
        -6 => 3_906,
        -5 => 3_121,
        -4 => 2_501,
        -3 => 1_991,
        -2 => 1_586,
        -1 => 1_277,
        0 => 1_024,
        1 => 820,
        2 => 655,
        3 => 526,
        4 => 423,
        5 => 335,
        6 => 272,
        7 => 215,
        8 => 172,
        9 => 137,
        10 => 110,
        11 => 87,
        12 => 70,
        13 => 56,
        14 => 45,
        15 => 36,
        16 => 29,
        17 => 23,
        18 => 18,
        _ => 15,
    }
}

/// Returns the canonical Linux `wmult` inverse multiplier for `nice`.
/// Values outside `-20..=19` are safely clamped.
#[must_use]
pub const fn nice_to_wmult(nice: i8) -> u64 {
    match clamp_nice(nice) {
        -20 => 48_388,
        -19 => 59_856,
        -18 => 76_040,
        -17 => 92_818,
        -16 => 118_348,
        -15 => 147_320,
        -14 => 184_698,
        -13 => 229_616,
        -12 => 287_308,
        -11 => 360_437,
        -10 => 449_829,
        -9 => 563_644,
        -8 => 704_093,
        -7 => 875_809,
        -6 => 1_099_582,
        -5 => 1_376_151,
        -4 => 1_717_300,
        -3 => 2_157_191,
        -2 => 2_708_050,
        -1 => 3_363_326,
        0 => 4_194_304,
        1 => 5_237_765,
        2 => 6_557_202,
        3 => 8_165_337,
        4 => 10_153_587,
        5 => 12_820_798,
        6 => 15_790_321,
        7 => 19_976_592,
        8 => 24_970_740,
        9 => 31_350_126,
        10 => 39_045_157,
        11 => 49_367_440,
        12 => 61_356_676,
        13 => 76_695_844,
        14 => 95_443_717,
        15 => 119_304_647,
        16 => 148_102_320,
        17 => 186_737_708,
        18 => 238_609_294,
        _ => 286_331_153,
    }
}

/// Scales physical execution time `delta_exec_ns` into virtual runtime (`kernel/sched/fair.c`
/// `calc_delta_fair()`).
///
/// Exact integer formula: `delta_exec_ns * NICE_0_LOAD / weight`, computed in `u128` to avoid
/// intermediate overflow and saturating to `u64::MAX` if the scaled value exceeds `u64`.
/// For `nice == 0` (`weight == NICE_0_LOAD`), returns `delta_exec_ns` unchanged.
#[must_use]
pub const fn calc_delta_fair(delta_exec_ns: u64, nice: i8) -> u64 {
    if delta_exec_ns == 0 {
        return 0;
    }
    let weight = nice_to_weight(nice);
    if weight == NICE_0_LOAD {
        return delta_exec_ns;
    }
    let numerator = (delta_exec_ns as u128).saturating_mul(NICE_0_LOAD as u128);
    let Some(scaled) = numerator.checked_div(weight as u128) else {
        return u64::MAX;
    };
    if scaled > u64::MAX as u128 {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// Computes the EEVDF virtual deadline: `vruntime_ns + calc_delta_fair(slice_ns, nice)`.
#[must_use]
pub const fn eevdf_deadline(vruntime_ns: u64, slice_ns: u64, nice: i8) -> u64 {
    vruntime_ns.saturating_add(calc_delta_fair(slice_ns, nice))
}

/// Computes the weight-averaged virtual runtime `V = sum(w_i * v_i) / sum(w_i)` used by EEVDF
/// to determine task eligibility (`lag_i = V - v_i >= 0`).
///
/// Returns `0` if `entries` is empty or the total weight is `0`.
#[must_use]
pub fn calc_weighted_avg_vruntime(entries: &[(u64, u64)]) -> u64 {
    let mut weighted_sum: u128 = 0;
    let mut total_weight: u128 = 0;
    for &(vruntime_ns, weight) in entries {
        if weight == 0 {
            continue;
        }
        weighted_sum =
            weighted_sum.saturating_add((vruntime_ns as u128).saturating_mul(weight as u128));
        total_weight = total_weight.saturating_add(weight as u128);
    }
    let Some(avg) = weighted_sum.checked_div(total_weight) else {
        return 0;
    };
    if avg > u64::MAX as u128 {
        u64::MAX
    } else {
        avg as u64
    }
}

/// Returns `true` if a task at `vruntime_ns` has non-negative EEVDF lag (`vruntime_ns <= avg_vruntime_ns`).
#[must_use]
pub const fn is_eligible(vruntime_ns: u64, avg_vruntime_ns: u64) -> bool {
    vruntime_ns <= avg_vruntime_ns
}

/// Snapshot of a task's fair-scheduling attributes used for wakeup preemption checks.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WakeupCandidate {
    pub pid: Pid,
    pub vruntime_ns: u64,
    pub deadline_ns: u64,
    pub nice: i8,
}

/// Determines whether `woken` should preempt `current` under CFS or EEVDF policy.
///
/// Mirrors Linux `wakeup_preempt_entity()` / EEVDF eligibility + deadline comparison with
/// granularity damping so tiny vruntime differences do not cause cache thrashing.
#[must_use]
pub fn check_wakeup_preempt(
    current: Option<WakeupCandidate>,
    woken: WakeupCandidate,
    avg_vruntime_ns: u64,
    policy: FairPolicy,
) -> (bool, WakeupPreemptReason) {
    let Some(curr) = current else {
        return (true, WakeupPreemptReason::IdleCpu);
    };

    if policy.eevdf_enabled {
        let woken_elig = is_eligible(woken.vruntime_ns, avg_vruntime_ns);
        let curr_elig = is_eligible(curr.vruntime_ns, avg_vruntime_ns);

        if woken_elig && !curr_elig {
            return (true, WakeupPreemptReason::HigherEligibility);
        }
        if !woken_elig && curr_elig {
            return (false, WakeupPreemptReason::None);
        }
        if woken.deadline_ns < curr.deadline_ns {
            let lead = curr.deadline_ns.saturating_sub(woken.deadline_ns);
            let gran = calc_delta_fair(policy.wakeup_granularity_ns, woken.nice);
            if lead >= gran {
                return (true, WakeupPreemptReason::EarlierDeadline);
            }
            return (false, WakeupPreemptReason::None);
        }
        if woken.deadline_ns > curr.deadline_ns {
            return (false, WakeupPreemptReason::None);
        }
        if woken.vruntime_ns < curr.vruntime_ns {
            let lead = curr.vruntime_ns.saturating_sub(woken.vruntime_ns);
            let gran = calc_delta_fair(policy.wakeup_granularity_ns, woken.nice);
            if lead >= gran {
                return (true, WakeupPreemptReason::LowerVruntime);
            }
            return (false, WakeupPreemptReason::None);
        }
        if woken.vruntime_ns == curr.vruntime_ns && woken.pid.0 < curr.pid.0 {
            return (true, WakeupPreemptReason::LowerPidTieBreak);
        }
        return (false, WakeupPreemptReason::None);
    }

    // Classic CFS wakeup preemption with scaled granularity.
    if woken.vruntime_ns < curr.vruntime_ns {
        let diff = curr.vruntime_ns.saturating_sub(woken.vruntime_ns);
        let gran = calc_delta_fair(policy.wakeup_granularity_ns, woken.nice);
        if diff >= gran {
            return (true, WakeupPreemptReason::LowerVruntime);
        }
        return (false, WakeupPreemptReason::None);
    }
    if woken.vruntime_ns == curr.vruntime_ns && woken.pid.0 < curr.pid.0 {
        return (true, WakeupPreemptReason::LowerPidTieBreak);
    }
    (false, WakeupPreemptReason::None)
}
