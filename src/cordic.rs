// SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0
//! Linux CORDIC I/Q helper from `lib/math/cordic.c`.
//!
//! `cordic_calc_iq` returns cosine and sine scaled by `2^16`. Angles outside
//! `[-180, 180]` are reduced before the 18-iteration rotation.

/// Initial real coordinate, `CORDIC_ANGLE_GEN`.
pub const CORDIC_ANGLE_GEN: i32 = 39797;
/// Fixed-point shift, `CORDIC_PRECISION_SHIFT`.
pub const CORDIC_PRECISION_SHIFT: u32 = 16;
/// Iteration count, `CORDIC_NUM_ITER`.
pub const CORDIC_NUM_ITER: u32 = CORDIC_PRECISION_SHIFT + 2;

const ARCTAN_TABLE: [i32; 18] = [
    2949120, 1740967, 919879, 466945, 234379, 117304, 58666, 29335, 14668, 7334, 3667, 1833, 917,
    458, 229, 115, 57, 29,
];

/// Linux `struct cordic_iq`. Values are scaled by `2^16`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CordicIq {
    /// In-phase (cosine) part.
    pub i: i32,
    /// Quadrature (sine) part.
    pub q: i32,
}

/// Linux `CORDIC_FIXED`.
#[must_use]
pub fn cordic_fixed(x: i32) -> i32 {
    x.wrapping_shl(CORDIC_PRECISION_SHIFT)
}

/// Linux `CORDIC_FLOAT`.
#[must_use]
pub fn cordic_float(x: i32) -> i32 {
    if x >= 0 {
        ((x >> (CORDIC_PRECISION_SHIFT - 1)) + 1) >> 1
    } else {
        -((((x.wrapping_neg()) >> (CORDIC_PRECISION_SHIFT - 1)) + 1) >> 1)
    }
}

/// Linux `cordic_calc_iq`. `theta` is an angle in degrees.
#[must_use]
pub fn cordic_calc_iq(theta: i32) -> CordicIq {
    let mut coord = CordicIq {
        i: CORDIC_ANGLE_GEN,
        q: 0,
    };
    let mut angle = 0i32;
    let theta_fixed = i64::from(cordic_fixed(theta));
    let signtheta = if theta_fixed < 0 { -1i64 } else { 1i64 };
    let half = i64::from(cordic_fixed(180));
    let full = i64::from(cordic_fixed(360));
    let mut theta = ((theta_fixed + half * signtheta) % full - half * signtheta) as i32;

    let mut signx = 1;
    if cordic_float(theta) > 90 {
        theta -= cordic_fixed(180);
        signx = -1;
    } else if cordic_float(theta) < -90 {
        theta += cordic_fixed(180);
        signx = -1;
    }

    for iter in 0..CORDIC_NUM_ITER {
        let valtmp = if theta > angle {
            let valtmp = coord.i - (coord.q >> iter);
            coord.q += coord.i >> iter;
            angle += ARCTAN_TABLE[iter as usize];
            valtmp
        } else {
            let valtmp = coord.i + (coord.q >> iter);
            coord.q -= coord.i >> iter;
            angle -= ARCTAN_TABLE[iter as usize];
            valtmp
        };
        coord.i = valtmp;
    }

    coord.i *= signx;
    coord.q *= signx;
    coord
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cordic_calc_iq_matches_linux_vectors() {
        let cases = [
            (0, 65541, 0),
            (1, 65524, 1148),
            (30, 56759, 32769),
            (45, 46342, 46341),
            (60, 32769, 56759),
            (90, 3, 65536),
            (120, -32768, 56759),
            (135, -46342, 46342),
            (180, -65541, 0),
            (-1, 65528, -1147),
            (-45, 46342, -46342),
            (-90, 0, -65538),
            (-135, -46342, -46341),
            (-180, -65541, 0),
            (270, 0, -65538),
            (360, 65541, 0),
            (-270, 3, 65536),
            (91, -1143, 65523),
            (-91, -1148, -65524),
        ];
        for (theta, i, q) in cases {
            assert_eq!(cordic_calc_iq(theta), CordicIq { i, q });
        }
        assert_eq!(cordic_fixed(1), 1 << 16);
        assert_eq!(cordic_float(cordic_fixed(90)), 90);
        assert_eq!(cordic_float(cordic_fixed(-90)), -90);

        // Extreme angles near i32 fixed-point limits must not overflow.
        let _ = cordic_calc_iq(32700);
        let _ = cordic_calc_iq(32767);
        let _ = cordic_calc_iq(-32768);
        let _ = cordic_calc_iq(i32::MAX);
        let _ = cordic_calc_iq(i32::MIN);
    }
}
