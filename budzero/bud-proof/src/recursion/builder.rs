//! The circuit builder.
//!
//! A circuit is a list of operations over wires. A wire holds one element of
//! the challenge field. Every place an operation touches a wire is a *port*,
//! and the LogUp bus of [`super::air`] forces all ports of one wire to hold
//! one value. There are three kinds of row content:
//!
//! - an arithmetic slot `a * b + c = d` over the challenge field;
//! - a constant port, whose value is preprocessed;
//! - one Poseidon permutation, whose rate lanes are ports of base-field
//!   wires. A lane port also proves that its wire is a base-field element.
//!
//! The builder computes every value while it records the structure. The
//! structure never depends on a value, so a circuit built over a zero witness
//! has the verification key of the real one
//! (`the_circuit_does_not_depend_on_the_witness`).

use std::collections::{BTreeSet, HashMap};

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::poseidon1::{default_goldilocks_poseidon1_12, Poseidon1Goldilocks};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;

use super::air::{
    fill_sboxes, ACC, ALU, ALU_PORTS, ALU_SLOTS, BIT, CONST_PORTS, FOLD_A, MAIN_WIDTH, PORT_ACC,
    PORT_ALPHA, PORT_ALU, PORT_BIT, PORT_IN, PORT_OUT, POW, PRE_WIDTH, P_CONST, P_F_CAP, P_F_CONT,
    P_F_ENFORCED, P_F_FOLD, P_F_K, P_F_PATH, P_F_RATE, P_PORTS, STATE,
};
use super::config::{DIGEST, EF, F, RATE, WIDTH};

/// One value of the circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Wire(u32);

/// What feeds one rate lane of a permutation.
#[derive(Clone, Copy, Debug)]
pub(super) enum Lane {
    /// The base-field wire.
    Wire(Wire),
    /// A witness no other row reads.
    Free(F),
    /// The same lane of the previous row's output.
    Chain,
    /// Zero.
    Zero,
}

/// The running sum of a leaf row: see [`Builder::leaf`].
#[derive(Clone, Copy, Debug)]
struct Fold {
    alpha: Wire,
    start: bool,
    a: EF,
    acc: EF,
}

/// One permutation row.
#[derive(Clone, Debug)]
struct HashRow {
    state: [F; WIDTH],
    out: [F; WIDTH],
    in_ports: [Option<Wire>; RATE],
    out_ports: [Option<Wire>; RATE],
    enforced: [bool; RATE],
    chain_rate: bool,
    chain_cap: bool,
    k: u64,
    path_bit: Option<Wire>,
    fold: Option<Fold>,
    acc_port: Option<Wire>,
}

/// A finished circuit: the preprocessed trace is the circuit, the main trace
/// the witness.
pub(super) struct Circuit {
    pub preprocessed: RowMajorMatrix<F>,
    pub main: RowMajorMatrix<F>,
    /// Whether every recorded relation holds for the witness.
    pub satisfied: bool,
    /// Permutations and arithmetic operations, for the measurements.
    pub hash_rows: usize,
    pub alu_ops: usize,
}

/// See the module documentation.
pub(super) struct Builder {
    perm: Poseidon1Goldilocks<WIDTH>,
    values: Vec<EF>,
    alu: Vec<[Wire; 4]>,
    constants: Vec<(Wire, EF)>,
    constant_of: HashMap<Vec<u64>, Wire>,
    is_constant: HashMap<Wire, EF>,
    cse: HashMap<(u8, Wire, Wire, Wire), Wire>,
    rows: Vec<HashRow>,
    /// Wires a gadget read as base elements without proving it: each must
    /// reach a lane port.
    base_required: BTreeSet<Wire>,
    satisfied: bool,
    pub zero: Wire,
    pub one: Wire,
}

fn limbs(value: EF) -> Vec<u64> {
    let coefficients: &[F] = value.as_basis_coefficients_slice();
    coefficients
        .iter()
        .map(PrimeField64::as_canonical_u64)
        .collect()
}

impl Builder {
    pub fn new() -> Self {
        let mut b = Self {
            perm: default_goldilocks_poseidon1_12(),
            values: Vec::new(),
            alu: Vec::new(),
            constants: Vec::new(),
            constant_of: HashMap::new(),
            is_constant: HashMap::new(),
            cse: HashMap::new(),
            rows: Vec::new(),
            base_required: BTreeSet::new(),
            satisfied: true,
            zero: Wire(0),
            one: Wire(0),
        };
        b.zero = b.constant(EF::ZERO);
        b.one = b.constant(EF::ONE);
        b
    }

    pub fn value(&self, wire: Wire) -> EF {
        self.values
            .get(wire.0 as usize)
            .copied()
            .unwrap_or(EF::ZERO)
    }

    /// The base-field value of a wire known to be a base element.
    pub fn base_value(&self, wire: Wire) -> F {
        let value = self.value(wire);
        let coefficients: &[F] = value.as_basis_coefficients_slice();
        coefficients.first().copied().unwrap_or(F::ZERO)
    }

    /// Whether every relation recorded so far holds.
    #[cfg(test)]
    pub const fn satisfied(&self) -> bool {
        self.satisfied
    }

    /// A new wire holding `value`, constrained by nothing yet.
    pub fn witness(&mut self, value: EF) -> Wire {
        let wire = Wire(u32::try_from(self.values.len()).unwrap_or(u32::MAX));
        self.values.push(value);
        wire
    }

    /// A witness that must turn out to be a base element: it has to reach a
    /// lane port before [`Self::finish`].
    pub fn base_witness(&mut self, value: F) -> Wire {
        let wire = self.witness(EF::from(value));
        self.base_required.insert(wire);
        wire
    }

    pub fn constant(&mut self, value: EF) -> Wire {
        let key = limbs(value);
        if let Some(wire) = self.constant_of.get(&key) {
            return *wire;
        }
        let wire = self.witness(value);
        self.constants.push((wire, value));
        self.constant_of.insert(key, wire);
        self.is_constant.insert(wire, value);
        wire
    }

    pub fn base_constant(&mut self, value: F) -> Wire {
        self.constant(EF::from(value))
    }

    fn check(&mut self, holds: bool) {
        self.satisfied &= holds;
    }

    fn op(&mut self, a: Wire, b: Wire, c: Wire, d: Wire) {
        let holds = self.value(a) * self.value(b) + self.value(c) == self.value(d);
        self.check(holds);
        self.alu.push([a, b, c, d]);
    }

    /// `a * b + c`.
    pub fn mul_add(&mut self, a: Wire, b: Wire, c: Wire) -> Wire {
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        if a == self.zero || b == self.zero {
            return c;
        }
        if c == self.zero && a == self.one {
            return b;
        }
        if c == self.zero && b == self.one {
            return a;
        }
        let value = self.value(a) * self.value(b) + self.value(c);
        if [a, b, c].iter().all(|w| self.is_constant.contains_key(w)) {
            return self.constant(value);
        }
        if let Some(wire) = self.cse.get(&(0, a, b, c)) {
            return *wire;
        }
        let d = self.witness(value);
        self.op(a, b, c, d);
        self.cse.insert((0, a, b, c), d);
        d
    }

    pub fn mul(&mut self, a: Wire, b: Wire) -> Wire {
        self.mul_add(a, b, self.zero)
    }

    pub fn add(&mut self, a: Wire, b: Wire) -> Wire {
        if a == self.zero {
            return b;
        }
        if b == self.zero {
            return a;
        }
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        self.mul_add(a, self.one, b)
    }

    /// `d - a * b`.
    pub fn sub_mul(&mut self, d: Wire, a: Wire, b: Wire) -> Wire {
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        if a == self.zero || b == self.zero {
            return d;
        }
        let value = self.value(d) - self.value(a) * self.value(b);
        if [a, b, d].iter().all(|w| self.is_constant.contains_key(w)) {
            return self.constant(value);
        }
        if let Some(wire) = self.cse.get(&(1, a, b, d)) {
            return *wire;
        }
        let c = self.witness(value);
        self.op(a, b, c, d);
        self.cse.insert((1, a, b, d), c);
        c
    }

    pub fn sub(&mut self, a: Wire, b: Wire) -> Wire {
        self.sub_mul(a, b, self.one)
    }

    pub fn assert_eq(&mut self, a: Wire, b: Wire) {
        if a != b {
            self.op(a, self.one, self.zero, b);
        }
    }

    /// `1 / a`; unsatisfiable when `a` is zero.
    pub fn inverse(&mut self, a: Wire) -> Wire {
        let value = self.value(a).try_inverse().unwrap_or(EF::ZERO);
        let inverse = self.witness(value);
        self.op(a, inverse, self.zero, self.one);
        inverse
    }

    /// `a^(2^times)`.
    pub fn square_times(&mut self, a: Wire, times: usize) -> Wire {
        (0..times).fold(a, |acc, _| self.mul(acc, acc))
    }

    /// `a^exponent` for an exponent fixed by the circuit.
    pub fn power(&mut self, a: Wire, exponent: usize) -> Wire {
        let mut acc = self.one;
        let mut square = a;
        let mut rest = exponent;
        while rest > 0 {
            if rest & 1 == 1 {
                acc = self.mul(acc, square);
            }
            rest >>= 1;
            if rest > 0 {
                square = self.mul(square, square);
            }
        }
        acc
    }

    /// The element whose basis coefficients are the base wires `limbs`.
    pub fn pack(&mut self, limbs: [Wire; 3]) -> Wire {
        let [x, x2] = self.basis();
        let low = self.mul_add(limbs[1], x, limbs[0]);
        self.mul_add(limbs[2], x2, low)
    }

    /// `X` and `X^2` of the extension basis.
    pub fn basis(&mut self) -> [Wire; 2] {
        [1, 2].map(|i| {
            let element = <EF as BasedVectorSpace<F>>::ith_basis_element(i);
            self.constant(element.unwrap_or(EF::ZERO))
        })
    }

    /// The 64 bits of the canonical representative of the base wire `wire`,
    /// low bit first.
    ///
    /// The bits are boolean and sum to the value over the field. The value
    /// `v + p` also fits in 64 bits for small `v`, so the last three rules
    /// refuse it: when the high word is all ones the low word is zero.
    pub fn bits(&mut self, wire: Wire) -> Vec<Wire> {
        let value = self.base_value(wire).as_canonical_u64();
        let bits: Vec<Wire> = (0..64)
            .map(|i| {
                let bit = self.witness(EF::from(F::from_u64((value >> i) & 1)));
                self.op(bit, bit, self.zero, bit);
                bit
            })
            .collect();
        let two = self.base_constant(F::TWO);
        let (low, high) = bits.split_at(32);
        let word = |b: &mut Self, bits: &[Wire]| {
            bits.iter()
                .rev()
                .fold(b.zero, |acc, bit| b.mul_add(acc, two, *bit))
        };
        let low = word(self, low);
        let high = word(self, high);
        let shift = self.base_constant(F::from_u64(1 << 32));
        let sum = self.mul_add(high, shift, low);
        self.assert_eq(sum, wire);
        let ones = self.base_constant(F::from_u64((1 << 32) - 1));
        let gap = self.sub(high, ones);
        let gap_inverse = self.witness(self.value(gap).try_inverse().unwrap_or(EF::ZERO));
        // `is_ones` is 1 exactly when `gap` is zero.
        let is_ones = self.sub_mul(self.one, gap, gap_inverse);
        self.op(is_ones, gap, self.zero, self.zero);
        self.op(is_ones, low, self.zero, self.zero);
        bits
    }

    /// Append one permutation. Returns its row.
    pub fn permute(
        &mut self,
        lanes: [Lane; RATE],
        chain_cap: bool,
        k: u64,
        path_bit: Option<Wire>,
    ) -> usize {
        let previous = self.rows.last().map_or([F::ZERO; WIDTH], |row| row.out);
        let mut state = [F::ZERO; WIDTH];
        if chain_cap {
            state[RATE..].copy_from_slice(&previous[RATE..]);
        }
        state[RATE] += F::from_u64(k);
        let mut row = HashRow {
            state,
            out: [F::ZERO; WIDTH],
            in_ports: [None; RATE],
            out_ports: [None; RATE],
            enforced: [false; RATE],
            chain_rate: lanes.iter().any(|lane| matches!(lane, Lane::Chain)),
            chain_cap,
            k,
            path_bit,
            fold: None,
            acc_port: None,
        };
        for (i, lane) in lanes.into_iter().enumerate() {
            row.state[i] = match lane {
                Lane::Wire(wire) => {
                    self.base_required.remove(&wire);
                    row.in_ports[i] = Some(wire);
                    let value = self.base_value(wire);
                    self.check(EF::from(value) == self.value(wire));
                    value
                }
                Lane::Free(value) => value,
                Lane::Chain => {
                    row.enforced[i] = true;
                    previous[i]
                }
                Lane::Zero => {
                    row.enforced[i] = true;
                    // One flag serves the row, so a row chains its unused
                    // lanes or clears them, never both.
                    if row.chain_rate {
                        self.satisfied = false;
                    }
                    F::ZERO
                }
            };
        }
        row.out = self.perm.permute(row.state);
        self.rows.push(row);
        self.rows.len() - 1
    }

    /// The wire of output lane `lane` of permutation `row`.
    pub fn out(&mut self, row: usize, lane: usize) -> Wire {
        let Some(value) = self.rows.get(row).and_then(|r| r.out.get(lane)).copied() else {
            self.satisfied = false;
            return self.zero;
        };
        if let Some(wire) = self.rows[row].out_ports[lane] {
            return wire;
        }
        let wire = self.witness(EF::from(value));
        self.rows[row].out_ports[lane] = Some(wire);
        wire
    }

    /// Require the digest of permutation `row` to be `digest`.
    pub fn expect_digest(&mut self, row: usize, digest: &[Wire; DIGEST]) {
        for (lane, expected) in digest.iter().enumerate() {
            let value = self.value(*expected);
            let Some(r) = self.rows.get_mut(row) else {
                self.satisfied = false;
                return;
            };
            if r.out_ports[lane].is_none() {
                r.out_ports[lane] = Some(*expected);
                let holds = EF::from(r.out[lane]) == value;
                self.check(holds);
            } else {
                let out = self.out(row, lane);
                self.assert_eq(out, *expected);
            }
        }
    }

    /// Hash one Merkle leaf (the padding-free sponge). `fold` names the batch
    /// challenge: the rows then also sum `alpha^i * leaf[i]` over the whole
    /// leaf, and the wire of that sum is returned.
    pub fn leaf(&mut self, leaf: &[Lane], alpha: Option<Wire>) -> (usize, Option<Wire>) {
        let mut last = 0;
        for (chunk_index, chunk) in leaf.chunks(RATE).enumerate() {
            let start = chunk_index == 0;
            let fill = if start { Lane::Zero } else { Lane::Chain };
            let mut lanes = [fill; RATE];
            for (slot, lane) in lanes.iter_mut().zip(chunk) {
                *slot = *lane;
            }
            let previous = self.rows.last().and_then(|row| row.fold);
            last = self.permute(lanes, !start, 0, None);
            if let Some(alpha) = alpha {
                let base = self.value(alpha);
                let (a, before) = match (start, previous) {
                    (false, Some(p)) => (p.a * base.exp_u64(RATE as u64), p.acc),
                    _ => (EF::ONE, EF::ZERO),
                };
                let row = &mut self.rows[last];
                let sum = base
                    .powers()
                    .zip(row.state)
                    .take(chunk.len())
                    .map(|(power, value)| power * value)
                    .sum::<EF>();
                row.fold = Some(Fold {
                    alpha,
                    start,
                    a,
                    acc: before + a * sum,
                });
            }
        }
        let sum = self.rows.get(last).and_then(|row| row.fold).map(|fold| {
            let wire = self.witness(fold.acc);
            self.rows[last].acc_port = Some(wire);
            wire
        });
        (last, sum)
    }

    /// Continue the row just appended up a Merkle path: `bits` select the
    /// side at each level, low bit first. Returns the row of the root.
    pub fn path(&mut self, bits: &[Wire], siblings: &[[F; DIGEST]]) -> usize {
        for (bit, sibling) in bits.iter().zip(siblings) {
            let current = self.rows.last().map_or([F::ZERO; WIDTH], |row| row.out);
            let right = self.value(*bit) == EF::ONE;
            let lanes = core::array::from_fn(|i| {
                let (half, lane) = (i / DIGEST, i % DIGEST);
                Lane::Free(if (half == 1) == right {
                    current[lane]
                } else {
                    sibling[lane]
                })
            });
            self.permute(lanes, false, 0, Some(*bit));
        }
        self.rows.len().saturating_sub(1)
    }

    /// The sponge over base wires: the digest of a statement.
    pub fn hash_wires(&mut self, input: &[Wire]) -> [Wire; DIGEST] {
        let lanes: Vec<Lane> = input.iter().map(|w| Lane::Wire(*w)).collect();
        let (row, _) = self.leaf(&lanes, None);
        core::array::from_fn(|lane| self.out(row, lane))
    }

    /// Lay the circuit out with `statement` as its public values.
    ///
    /// # Errors
    ///
    /// A gadget left a wire it reads as a base element without a lane port.
    pub fn finish(mut self, statement: [Wire; DIGEST]) -> Result<Circuit, String> {
        if let Some(wire) = self.base_required.first() {
            return Err(format!(
                "wire {} is read as a base element and no lane proves it",
                wire.0
            ));
        }
        // Row 0, slot 0 holds the public values: the AIR ties `a` to the
        // first three and `b` to the fourth.
        let [s0, s1, s2, s3] = statement;
        let first = self.pack([s0, s1, s2]);
        let product = self.witness(self.value(first) * self.value(s3));
        self.op(first, s3, self.zero, product);
        let last = self.alu.len() - 1;
        self.alu.swap(0, last);

        let rows = [
            self.rows.len() + 1,
            self.alu.len().div_ceil(ALU_SLOTS),
            self.constants.len().div_ceil(CONST_PORTS),
        ]
        .into_iter()
        .max()
        .unwrap_or(1)
        .next_power_of_two()
        .max(64);

        // Ports per wire: the first occurrence balances all others.
        let mut count = vec![0u64; self.values.len()];
        let mut visit = |wire: &Wire| {
            if let Some(n) = count.get_mut(wire.0 as usize) {
                *n += 1;
            }
        };
        self.alu.iter().flatten().for_each(&mut visit);
        self.constants.iter().for_each(|(w, _)| visit(w));
        for row in &self.rows {
            row.in_ports
                .iter()
                .chain(&row.out_ports)
                .chain([&row.path_bit, &row.acc_port])
                .flatten()
                .for_each(&mut visit);
            if let Some(fold) = &row.fold {
                visit(&fold.alpha);
            }
        }

        let mut pre = vec![F::ZERO; rows * PRE_WIDTH];
        let mut main = vec![F::ZERO; rows * MAIN_WIDTH];
        let mut seen = vec![false; self.values.len()];
        let mut port = |cells: &mut [F], wire: Wire| {
            let index = wire.0 as usize;
            cells[0] = F::from_u64(index as u64);
            cells[1] = if seen[index] {
                F::NEG_ONE
            } else {
                seen[index] = true;
                F::from_u64(count[index] - 1)
            };
        };
        let write = |cells: &mut [F], value: EF| {
            let coefficients: &[F] = value.as_basis_coefficients_slice();
            cells[..3].copy_from_slice(coefficients);
        };

        for (i, op) in self.alu.iter().enumerate() {
            let (row, slot) = (i / ALU_SLOTS, i % ALU_SLOTS);
            for (j, wire) in op.iter().enumerate() {
                let p = P_PORTS + 2 * (PORT_ALU + slot * ALU_PORTS + j);
                port(&mut pre[row * PRE_WIDTH + p..][..2], *wire);
                let m = row * MAIN_WIDTH + ALU + 3 * (slot * ALU_PORTS + j);
                write(&mut main[m..], self.value(*wire));
            }
        }
        for (i, (wire, value)) in self.constants.iter().enumerate() {
            let (row, slot) = (i / CONST_PORTS, i % CONST_PORTS);
            let p = row * PRE_WIDTH + P_CONST + 5 * slot;
            port(&mut pre[p..][..2], *wire);
            write(&mut pre[p + 2..], *value);
        }
        for (i, row) in self.rows.iter().enumerate() {
            let at = i + 1;
            let ports = at * PRE_WIDTH + P_PORTS;
            for lane in 0..RATE {
                if let Some(wire) = row.in_ports[lane] {
                    port(&mut pre[ports + 2 * (PORT_IN + lane)..][..2], wire);
                }
                if let Some(wire) = row.out_ports[lane] {
                    port(&mut pre[ports + 2 * (PORT_OUT + lane)..][..2], wire);
                }
            }
            if let Some(bit) = row.path_bit {
                port(&mut pre[ports + 2 * PORT_BIT..][..2], bit);
                main[at * MAIN_WIDTH + BIT] = self.base_value(bit);
            }
            // The row before carries the flags of this one.
            let flags = &mut pre[i * PRE_WIDTH..][..PRE_WIDTH];
            for lane in 0..RATE {
                flags[P_F_ENFORCED + lane] = F::from_bool(row.enforced[lane]);
            }
            flags[P_F_RATE] = F::from_bool(row.chain_rate);
            flags[P_F_CAP] = F::from_bool(row.chain_cap);
            flags[P_F_K] = F::from_u64(row.k);
            flags[P_F_PATH] = F::from_bool(row.path_bit.is_some());
            if let Some(fold) = row.fold {
                flags[P_F_FOLD] = F::ONE;
                flags[P_F_CONT] = F::from_bool(!fold.start);
                port(&mut pre[ports + 2 * PORT_ALPHA..][..2], fold.alpha);
                let cells = &mut main[at * MAIN_WIDTH..][..MAIN_WIDTH];
                let alpha = self.value(fold.alpha);
                for (j, power) in alpha.powers().skip(1).take(4).enumerate() {
                    write(&mut cells[POW + 3 * j..], power);
                }
                write(&mut cells[FOLD_A..], fold.a);
                write(&mut cells[ACC..], fold.acc);
            }
            if let Some(wire) = row.acc_port {
                port(&mut pre[ports + 2 * PORT_ACC..][..2], wire);
            }
        }
        // Every row runs the permutation, the empty ones over a zero state.
        for (at, cells) in main.chunks_mut(MAIN_WIDTH).enumerate() {
            let state = at
                .checked_sub(1)
                .and_then(|i| self.rows.get(i))
                .map_or([F::ZERO; WIDTH], |row| row.state);
            cells[STATE..STATE + WIDTH].copy_from_slice(&state);
            fill_sboxes(cells);
        }
        Ok(Circuit {
            preprocessed: RowMajorMatrix::new(pre, PRE_WIDTH),
            main: RowMajorMatrix::new(main, MAIN_WIDTH),
            satisfied: self.satisfied,
            hash_rows: self.rows.len(),
            alu_ops: self.alu.len(),
        })
    }
}
