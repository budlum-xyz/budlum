//! The rule behind `crates/bud-core/src/class_table.rs`, in whole numbers.
//!
//! Up to 128 Full holders a class lets a fixed fraction of them go. Past
//! that the fraction would pay for more than the class promises, so `f` is
//! the least number that keeps the class's aim: a group which offers the
//! share `1 / one_in` of all quota holds more than `f` of `n` drawn holders
//! with probability at most `2^-bits` (a binomial tail). Both sides are
//! multiplied by `one_in^n`, so the comparison is between two integers and
//! no rounding enters it.
//!
//! `budlum-core`'s tests read this file too, so it uses nothing but `std`.

/// Holders one segment may have at most.
pub const MOST_HOLDERS: u32 = 1_024;

/// Holders up to which the fraction decides.
pub const FRACTION_HOLDERS: u32 = 128;

/// What a class lets go and what it aims at.
#[derive(Debug, Clone, Copy)]
pub struct Aim {
    /// The class's name.
    pub name: &'static str,
    /// The fraction of holders it lets go, in ppm.
    pub fault_ppm: u32,
    /// The group holds one part in this many of all quota.
    pub one_in: u64,
    /// The chance it passes `f` is at most two to minus this.
    pub bits: u32,
}

/// The classes, strongest first.
pub const AIMS: [Aim; 3] = [
    Aim {
        name: "kale",
        fault_ppm: 333_333,
        one_in: 10,
        bits: 41,
    },
    Aim {
        name: "denge",
        fault_ppm: 200_000,
        one_in: 20,
        bits: 29,
    },
    Aim {
        name: "yalin",
        fault_ppm: 125_000,
        one_in: 40,
        bits: 25,
    },
];

/// The lower half of `wide`.
fn low(wide: u128) -> u64 {
    u64::try_from(wide & u128::from(u64::MAX)).unwrap_or(u64::MAX)
}

/// A whole number, low limb first, with no zero limb on top.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Big(Vec<u64>);

impl Big {
    fn one() -> Self {
        Self(vec![1])
    }

    fn times(&mut self, by: u64) {
        let mut carry = 0u128;
        for limb in &mut self.0 {
            carry += u128::from(*limb) * u128::from(by);
            *limb = low(carry);
            carry >>= 64;
        }
        if carry > 0 {
            self.0.push(low(carry));
        }
    }

    /// Divide by `by`, which divides the number.
    fn over(&mut self, by: u64) {
        let mut rest = 0u128;
        for limb in self.0.iter_mut().rev() {
            rest = rest << 64 | u128::from(*limb);
            *limb = low(rest / u128::from(by));
            rest %= u128::from(by);
        }
        assert_eq!(rest, 0, "a binomial term divides evenly");
        self.trim();
    }

    fn plus(&mut self, other: &Self) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        let mut carry = false;
        for (at, limb) in self.0.iter_mut().enumerate() {
            let (sum, over) = limb.overflowing_add(other.0.get(at).copied().unwrap_or(0));
            let (sum, again) = sum.overflowing_add(u64::from(carry));
            *limb = sum;
            carry = over || again;
        }
        if carry {
            self.0.push(1);
        }
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn at_most(&self, other: &Self) -> bool {
        self.0.len() < other.0.len()
            || (self.0.len() == other.0.len() && self.0.iter().rev().le(other.0.iter().rev()))
    }
}

/// The least `f` of `n` holders that keeps `aim`.
#[must_use]
pub fn least_faults(n: u32, aim: &Aim) -> u32 {
    let mut whole = Big::one();
    for _ in 0..n {
        whole.times(aim.one_in);
    }
    // The terms C(n, i) (one_in - 1)^(n - i), times 2^bits, from i = n down.
    let mut term = Big::one();
    term.times(1 << aim.bits);
    let mut tail = Big(Vec::new());
    for i in (1..=n).rev() {
        tail.plus(&term);
        if !tail.at_most(&whole) {
            return i;
        }
        term.times(u64::from(i) * (aim.one_in - 1));
        term.over(u64::from(n - i + 1));
    }
    0
}

/// The failures `aim` tolerates of `n` holders.
#[must_use]
pub fn faults(n: u32, aim: &Aim) -> u32 {
    if n <= FRACTION_HOLDERS {
        let part = u64::from(n) * u64::from(aim.fault_ppm) / 1_000_000;
        u32::try_from(part).unwrap_or(u32::MAX).max(1)
    } else {
        least_faults(n, aim)
    }
}
