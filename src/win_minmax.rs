// SPDX-License-Identifier: GPL-2.0-only
//! Windowed min/max tracker matching Linux `lib/win_minmax.c`.

/// One timed sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MinmaxSample {
    /// Time the measurement was taken.
    pub t: u32,
    /// Measured value.
    pub v: u32,
}

/// State for the parameterized min-max tracker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Minmax {
    s: [MinmaxSample; 3],
}

impl Minmax {
    /// Empty tracker. Call [`minmax_reset`] before the first sample.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            s: [MinmaxSample { t: 0, v: 0 }; 3],
        }
    }

    /// Best sample currently tracked.
    #[must_use]
    pub const fn samples(self) -> [MinmaxSample; 3] {
        self.s
    }
}

impl Default for Minmax {
    fn default() -> Self {
        Self::new()
    }
}

/// Current best value.
#[must_use]
pub fn minmax_get(m: &Minmax) -> u32 {
    m.s[0].v
}

/// Reset the tracker to a single sample.
pub fn minmax_reset(m: &mut Minmax, t: u32, meas: u32) -> u32 {
    let val = MinmaxSample { t, v: meas };
    m.s[2] = val;
    m.s[1] = val;
    m.s[0] = val;
    m.s[0].v
}

fn minmax_subwin_update(m: &mut Minmax, win: u32, val: MinmaxSample) -> u32 {
    let dt = val.t.wrapping_sub(m.s[0].t);

    if dt > win {
        m.s[0] = m.s[1];
        m.s[1] = m.s[2];
        m.s[2] = val;
        if val.t.wrapping_sub(m.s[0].t) > win {
            m.s[0] = m.s[1];
            m.s[1] = m.s[2];
            m.s[2] = val;
        }
    } else if m.s[1].t == m.s[0].t && dt > win / 4 {
        m.s[2] = val;
        m.s[1] = val;
    } else if m.s[2].t == m.s[1].t && dt > win / 2 {
        m.s[2] = val;
    }
    m.s[0].v
}

/// Update the running maximum over window `win`.
pub fn minmax_running_max(m: &mut Minmax, win: u32, t: u32, meas: u32) -> u32 {
    let val = MinmaxSample { t, v: meas };

    if val.v >= m.s[0].v || val.t.wrapping_sub(m.s[2].t) > win {
        return minmax_reset(m, t, meas);
    }

    if val.v >= m.s[1].v {
        m.s[2] = val;
        m.s[1] = val;
    } else if val.v >= m.s[2].v {
        m.s[2] = val;
    }

    minmax_subwin_update(m, win, val)
}

/// Update the running minimum over window `win`.
pub fn minmax_running_min(m: &mut Minmax, win: u32, t: u32, meas: u32) -> u32 {
    let val = MinmaxSample { t, v: meas };

    if val.v <= m.s[0].v || val.t.wrapping_sub(m.s[2].t) > win {
        return minmax_reset(m, t, meas);
    }

    if val.v <= m.s[1].v {
        m.s[2] = val;
        m.s[1] = val;
    } else if val.v <= m.s[2].v {
        m.s[2] = val;
    }

    minmax_subwin_update(m, win, val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_and_get() {
        let mut m = Minmax::new();
        assert_eq!(minmax_reset(&mut m, 0, 10), 10);
        assert_eq!(minmax_get(&m), 10);
        assert_eq!(m.samples()[1], MinmaxSample { t: 0, v: 10 });
    }

    #[test]
    fn running_max_tracks_window() {
        let mut m = Minmax::new();
        minmax_reset(&mut m, 0, 10);
        assert_eq!(minmax_running_max(&mut m, 100, 1, 5), 10);
        assert_eq!(minmax_running_max(&mut m, 100, 2, 20), 20);
        assert_eq!(minmax_running_max(&mut m, 100, 3, 15), 20);
        assert_eq!(minmax_running_max(&mut m, 100, 200, 1), 1);
    }

    #[test]
    fn running_min_tracks_window() {
        let mut m = Minmax::new();
        minmax_reset(&mut m, 0, 10);
        assert_eq!(minmax_running_min(&mut m, 100, 1, 15), 10);
        assert_eq!(minmax_running_min(&mut m, 100, 2, 5), 5);
        assert_eq!(minmax_running_min(&mut m, 100, 3, 8), 5);
        assert_eq!(minmax_running_min(&mut m, 100, 200, 50), 50);
    }

    #[test]
    fn running_max_fills_subwindows() {
        let mut m = Minmax::new();
        minmax_reset(&mut m, 0, 100);
        assert_eq!(minmax_running_max(&mut m, 100, 10, 50), 100);
        assert_eq!(
            m.samples(),
            [
                MinmaxSample { t: 0, v: 100 },
                MinmaxSample { t: 0, v: 100 },
                MinmaxSample { t: 0, v: 100 }
            ]
        );
        assert_eq!(minmax_running_max(&mut m, 100, 30, 40), 100);
        assert_eq!(m.samples()[1], MinmaxSample { t: 30, v: 40 });
        assert_eq!(minmax_running_max(&mut m, 100, 60, 30), 100);
        assert_eq!(m.samples()[2], MinmaxSample { t: 60, v: 30 });
        assert_eq!(minmax_running_max(&mut m, 100, 110, 20), 40);
        assert_eq!(m.samples()[0], MinmaxSample { t: 30, v: 40 });
    }
}
