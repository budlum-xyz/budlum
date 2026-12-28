//! The outer code: an object survives the loss of a whole segment.
//!
//! The fountain code keeps a segment while enough of its own holders stand.
//! The outer code adds what no segment can give itself: the segments of an
//! object go in groups of [`GROUP`], and each group gets `P` parity segments
//! (one to [`MAX_PARITY`]). Any `P` segments of a group come back from the
//! rest.
//!
//! Byte `j` of parity row `r` is the sum over the group's segments `i` of
//! `c(r, i)` times their byte `j`, in GF(2^8), with the Cauchy coefficients
//! `c(r, i) = 1 / ((GROUP + r) xor i)`. Every square submatrix of a Cauchy
//! matrix has an inverse, so any loss of at most `P` is solvable. A short
//! last segment counts as padded with zeros here and nowhere else.
//!
//! The parity segments are the segments of an object of their own, whose
//! bytes are nothing but parity (no object header). Its registration names
//! the data object ([`super::ids::OuterEntry`]); the data object's
//! record and key do not change, and no reader touches the parity until a
//! segment is lost.

use super::limits::Profile;
use super::segment::Segmentation;
use std::io::{self, Write};

/// Data segments of one group.
pub const GROUP: u64 = 64;
/// Parity segments a group may have.
///
/// Convenience: `fuzz/fuzz_targets/bud_outer_decode.rs` draws within it.
pub const MAX_PARITY: u8 = 3;

/// GF(2^8) over x^8 + x^4 + x^3 + x^2 + 1.
const POLY: u16 = 0x11D;

const fn tables() -> ([u8; 256], [u8; 510]) {
    let mut log = [0u8; 256];
    let mut exp = [0u8; 510];
    let mut x = 1u16;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    (log, exp)
}

static TABLES: ([u8; 256], [u8; 510]) = tables();

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let (log, exp) = &TABLES;
    exp[usize::from(log[usize::from(a)]) + usize::from(log[usize::from(b)])]
}

/// The inverse of `a`, which is not zero.
fn inverse(a: u8) -> u8 {
    let (log, exp) = &TABLES;
    exp[255 - usize::from(log[usize::from(a)])]
}

/// The coefficient of data segment `at` in parity row `row`.
fn coefficient(row: usize, at: usize) -> u8 {
    inverse((GROUP as u8 + row as u8) ^ at as u8)
}

/// `sum += factor * bytes`, byte by byte.
fn add_scaled(sum: &mut [u8], factor: u8, bytes: &[u8]) {
    let mut row = [0u8; 256];
    for (x, slot) in (0u8..=255).zip(row.iter_mut()) {
        *slot = mul(factor, x);
    }
    for (s, b) in sum.iter_mut().zip(bytes) {
        *s ^= row[usize::from(*b)];
    }
}

/// How the parity of an object is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    data: Segmentation,
    parity: u8,
}

impl Layout {
    /// The layout of `parity` rows over an object of `object_len` bytes.
    /// `None` for a row count or a profile the code has not.
    #[must_use]
    pub fn new(object_len: u64, profile: &Profile, parity: u8) -> Option<Self> {
        if parity == 0 || parity > MAX_PARITY {
            return None;
        }
        let data = Segmentation::new(object_len, profile)?;
        (data.count() > 0).then_some(Self { data, parity })
    }

    /// Parity segments of each group.
    #[must_use]
    pub const fn parity(&self) -> u8 {
        self.parity
    }

    /// Groups of the object.
    #[must_use]
    pub const fn groups(&self) -> u64 {
        self.data.count().div_ceil(GROUP)
    }

    /// The data segments of `group`.
    #[must_use]
    pub fn members(&self, group: u64) -> std::ops::Range<u64> {
        let count = self.data.count();
        let start = group.saturating_mul(GROUP).min(count);
        start..start.saturating_add(GROUP).min(count)
    }

    /// The parity object's segment that holds `row` of `group`.
    #[must_use]
    pub fn parity_segment(&self, group: u64, row: u8) -> u64 {
        group
            .saturating_mul(u64::from(self.parity))
            .saturating_add(u64::from(row))
    }

    /// The bytes a parity row of `group` covers: its longest segment.
    fn width(&self, group: u64) -> u64 {
        self.data.len(self.members(group).start).unwrap_or(0)
    }

    /// The parity object's length. Its segments are whole ones, except that
    /// the last stops where the last group's longest segment does.
    /// `None` when it does not fit a `u64`.
    #[must_use]
    pub fn parity_len(&self) -> Option<u64> {
        let last = self.groups() - 1;
        self.groups()
            .checked_mul(u64::from(self.parity))?
            .checked_sub(1)?
            .checked_mul(self.data.segment_bytes())?
            .checked_add(self.width(last))
    }
}

/// One group on its way: the parity of what was added, and what is missing.
/// It holds one buffer a parity row, whatever the group's size.
pub struct GroupCode {
    /// Row `r`: the sum of the data added, plus the parity once added.
    sums: Vec<Vec<u8>>,
    data: Vec<bool>,
    rows: Vec<bool>,
}

/// What a group's loss gave back, by place in the group.
///
/// Convenience: what `GroupCode::recover` returns; `src/bud/duty/group.rs`
/// calls it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Data segments, zero-padded to the row width.
    pub data: Vec<(usize, Vec<u8>)>,
    /// Parity rows.
    pub parity: Vec<(usize, Vec<u8>)>,
}

impl GroupCode {
    /// An empty group of `members` data segments and `parity` rows of
    /// `width` bytes. `None` outside the code's bounds.
    #[must_use]
    pub fn new(members: usize, parity: usize, width: usize) -> Option<Self> {
        let fits = (1..=GROUP as usize).contains(&members)
            && (1..=usize::from(MAX_PARITY)).contains(&parity);
        fits.then(|| Self {
            sums: vec![vec![0; width]; parity],
            data: vec![false; members],
            rows: vec![false; parity],
        })
    }

    /// Add data segment `at`. False, and nothing changes, when it is out of
    /// place, longer than the rows or there already.
    pub fn add_data(&mut self, at: usize, bytes: &[u8]) -> bool {
        let width = self.width();
        match self.data.get_mut(at) {
            Some(seen) if !*seen && bytes.len() <= width => *seen = true,
            _ => return false,
        }
        for (row, sum) in self.sums.iter_mut().enumerate() {
            add_scaled(sum, coefficient(row, at), bytes);
        }
        true
    }

    /// Add parity row `row`, as [`Self::add_data`].
    pub fn add_parity(&mut self, row: usize, bytes: &[u8]) -> bool {
        let (Some(seen), Some(sum)) = (self.rows.get_mut(row), self.sums.get_mut(row)) else {
            return false;
        };
        if *seen || bytes.len() > sum.len() {
            return false;
        }
        *seen = true;
        for (s, b) in sum.iter_mut().zip(bytes) {
            *s ^= b;
        }
        true
    }

    /// The bytes of a row.
    #[must_use]
    pub fn width(&self) -> usize {
        self.sums.first().map_or(0, Vec::len)
    }

    /// Data segments not added yet.
    #[must_use]
    pub fn missing(&self) -> usize {
        self.data.iter().filter(|seen| !**seen).count()
    }

    /// Whether [`Self::recover`] would give everything back.
    #[must_use]
    pub fn is_enough(&self) -> bool {
        self.missing() <= self.rows.iter().filter(|seen| **seen).count()
    }

    /// Every data segment and parity row that was not added. `None` while
    /// more data segments are missing than parity rows were added.
    #[must_use]
    pub fn recover(mut self) -> Option<Recovered> {
        if !self.is_enough() {
            return None;
        }
        let missing: Vec<usize> = (0..self.data.len())
            .filter(|at| self.data.get(*at) == Some(&false))
            .collect();
        let rows: Vec<usize> = (0..self.rows.len())
            .filter(|row| self.rows.get(*row) == Some(&true))
            .take(missing.len())
            .collect();
        let inverse = invert(
            rows.iter()
                .map(|row| missing.iter().map(|at| coefficient(*row, *at)).collect())
                .collect(),
        )?;
        let width = self.width();
        let mut out = Recovered::default();
        for (at, factors) in missing.iter().zip(&inverse) {
            let mut bytes = vec![0; width];
            for (row, factor) in rows.iter().zip(factors) {
                add_scaled(&mut bytes, *factor, self.sums.get(*row)?);
            }
            out.data.push((*at, bytes));
        }
        for (row, sum) in self.sums.iter_mut().enumerate() {
            if self.rows.get(row) == Some(&true) {
                continue;
            }
            for (at, bytes) in &out.data {
                add_scaled(sum, coefficient(row, *at), bytes);
            }
            out.parity.push((row, std::mem::take(sum)));
        }
        Some(out)
    }
}

/// The inverse of a square matrix, by Gauss and Jordan. `None` for a
/// singular one, which no Cauchy submatrix is.
fn invert(mut a: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let n = a.len();
    for (at, row) in a.iter_mut().enumerate() {
        row.extend((0..n).map(|c| u8::from(c == at)));
    }
    for col in 0..n {
        let pivot = (col..n).find(|r| a.get(*r).and_then(|r| r.get(col)) != Some(&0))?;
        a.swap(col, pivot);
        let mut lead = a.get(col)?.clone();
        let scale = inverse(*lead.get(col)?);
        for x in &mut lead {
            *x = mul(*x, scale);
        }
        for (at, row) in a.iter_mut().enumerate() {
            if at == col {
                row.clone_from(&lead);
            } else {
                let factor = *row.get(col)?;
                add_scaled(row, factor, &lead);
            }
        }
    }
    Some(a.into_iter().map(|row| row[n..].to_vec()).collect())
}

/// Writes the parity object of an object whose segments come in order,
/// with one buffer a parity row in memory.
pub struct ParityWriter<W: Write> {
    layout: Layout,
    out: W,
    next: u64,
    group: Option<GroupCode>,
}

impl<W: Write> ParityWriter<W> {
    /// A writer of `layout`'s parity to `out`.
    pub const fn new(layout: Layout, out: W) -> Self {
        Self {
            layout,
            out,
            next: 0,
            group: None,
        }
    }

    /// The next data segment's bytes.
    ///
    /// # Errors
    ///
    /// The output's error, and [`io::ErrorKind::InvalidInput`] for a segment
    /// that is not the layout's next.
    pub fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        let bad = || io::Error::from(io::ErrorKind::InvalidInput);
        let layout = self.layout;
        if layout.data.len(self.next) != Some(bytes.len() as u64) {
            return Err(bad());
        }
        let group = self.next / GROUP;
        let members = layout.members(group);
        let mut code = match self.group.take() {
            Some(code) => code,
            None => GroupCode::new(
                usize::try_from(members.end - members.start).map_err(|_| bad())?,
                usize::from(layout.parity),
                usize::try_from(layout.width(group)).map_err(|_| bad())?,
            )
            .ok_or_else(bad)?,
        };
        let at = usize::try_from(self.next - members.start).map_err(|_| bad())?;
        if !code.add_data(at, bytes) {
            return Err(bad());
        }
        self.next += 1;
        if self.next < members.end {
            self.group = Some(code);
            return Ok(());
        }
        let last = group + 1 == layout.groups();
        let whole = layout.data.segment_bytes();
        for (row, mut parity) in code.recover().ok_or_else(bad)?.parity {
            // Only the object's very last segment may be short.
            if !(last && row + 1 == usize::from(layout.parity)) {
                parity.resize(usize::try_from(whole).map_err(|_| bad())?, 0);
            }
            self.out.write_all(&parity)?;
        }
        Ok(())
    }

    /// The output, once every segment was pushed.
    ///
    /// # Errors
    ///
    /// The output's error, and [`io::ErrorKind::UnexpectedEof`] while
    /// segments are missing.
    pub fn finish(mut self) -> io::Result<W> {
        if self.next != self.layout.data.count() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.out.flush()?;
        Ok(self.out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };
    const SEGMENT: usize = 128 * 16;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// An object of `segments` and its parity object, both cut in segments.
    fn coded(len: usize, parity: u8) -> (Layout, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let object = noise(len, 7);
        let layout = Layout::new(len as u64, &SMALL, parity).unwrap();
        let mut writer = ParityWriter::new(layout, Vec::new());
        let data: Vec<Vec<u8>> = object.chunks(SEGMENT).map(<[u8]>::to_vec).collect();
        for segment in &data {
            writer.push(segment).unwrap();
        }
        let made = writer.finish().unwrap();
        assert_eq!(made.len() as u64, layout.parity_len().unwrap());
        let made = made.chunks(SEGMENT).map(<[u8]>::to_vec).collect();
        (layout, data, made)
    }

    #[test]
    fn the_field_and_every_cauchy_minor_invert() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inverse(a)), 1);
        }
        for rows in [[0usize, 1], [0, 2], [1, 2]] {
            for i in 0..GROUP as usize {
                for j in i + 1..GROUP as usize {
                    let m = rows
                        .iter()
                        .map(|r| vec![coefficient(*r, i), coefficient(*r, j)])
                        .collect();
                    assert!(invert(m).is_some(), "{rows:?} {i} {j}");
                }
            }
        }
        for i in 0..GROUP as usize {
            for j in i + 1..GROUP as usize {
                for k in j + 1..GROUP as usize {
                    let m = (0..3)
                        .map(|r| [i, j, k].map(|c| coefficient(r, c)).to_vec())
                        .collect();
                    assert!(invert(m).is_some(), "{i} {j} {k}");
                }
            }
        }
    }

    #[test]
    fn a_group_rebuilds_any_p_segments_from_the_rest() {
        for parity in 1..=MAX_PARITY {
            let rows = usize::from(parity);
            for members in [1usize, 2, 5, 9, 64] {
                let (_, data, made) = coded(members * SEGMENT, parity);
                let all = members + rows;
                // Every loss of `rows` among data and parity together.
                let mut lost: Vec<usize> = (0..rows).collect();
                let step = if members == 64 { 7 } else { 1 };
                let mut seen = 0usize;
                loop {
                    if seen.is_multiple_of(step) {
                        let mut code = GroupCode::new(members, rows, SEGMENT).unwrap();
                        for (at, segment) in data.iter().enumerate() {
                            if !lost.contains(&at) {
                                assert!(code.add_data(at, segment));
                                assert!(!code.add_data(at, segment), "once");
                            }
                        }
                        for (row, segment) in made.iter().enumerate() {
                            if !lost.contains(&(members + row)) {
                                assert!(code.add_parity(row, segment));
                            }
                        }
                        let back = code.recover().unwrap();
                        assert_eq!(back.data.len() + back.parity.len(), rows);
                        for (at, bytes) in back.data {
                            assert_eq!(bytes, data[at], "{lost:?}");
                        }
                        for (row, bytes) in back.parity {
                            assert_eq!(bytes, made[row], "{lost:?}");
                        }
                    }
                    seen += 1;
                    // The next combination in order.
                    let Some(i) = (0..rows).rev().find(|i| lost[*i] < all - rows + i) else {
                        break;
                    };
                    lost[i] += 1;
                    for j in i + 1..rows {
                        lost[j] = lost[j - 1] + 1;
                    }
                }
            }
        }
    }

    #[test]
    fn one_loss_too_many_is_refused() {
        let (_, data, made) = coded(8 * SEGMENT, 2);
        let mut code = GroupCode::new(8, 2, SEGMENT).unwrap();
        for (at, segment) in data.iter().enumerate().skip(3) {
            assert!(code.add_data(at, segment));
        }
        for (row, segment) in made.iter().enumerate() {
            assert!(code.add_parity(row, segment));
        }
        assert_eq!(code.missing(), 3);
        assert!(code.recover().is_none());
    }

    #[test]
    fn a_short_tail_segment_is_padded_for_the_parity_only() {
        // Two groups; the second holds one whole segment and a short one.
        let len = 65 * SEGMENT + 300;
        let (layout, data, made) = coded(len, 2);
        assert_eq!((layout.groups(), layout.members(1)), (2, 64..66));
        assert_eq!(data.last().unwrap().len(), 300, "the data is not padded");
        assert_eq!(made.len(), 4);
        let mut code = GroupCode::new(2, 2, SEGMENT).unwrap();
        assert!(code.add_parity(0, &made[2]));
        assert!(code.add_parity(1, &made[3]));
        let back = code.recover().unwrap();
        assert_eq!(back.data[0].1, data[64]);
        assert_eq!(back.data[1].1[..300], data[65][..]);
        assert!(back.data[1].1[300..].iter().all(|b| *b == 0));

        // A group of one short segment: its last parity row stops with it.
        let (layout, data, made) = coded(64 * SEGMENT + 300, 2);
        assert_eq!(layout.parity_len(), Some(3 * SEGMENT as u64 + 300));
        let mut code = GroupCode::new(1, 2, 300).unwrap();
        assert!(code.add_parity(1, &made[3]));
        assert_eq!(code.recover().unwrap().data[0].1, data[64]);
    }

    #[test]
    fn a_writer_takes_the_layouts_segments_and_no_others() {
        let layout = Layout::new(3 * SEGMENT as u64, &SMALL, 1).unwrap();
        let mut writer = ParityWriter::new(layout, Vec::new());
        assert!(writer.push(&[0; 10]).is_err());
        writer.push(&[1; SEGMENT]).unwrap();
        assert!(writer.finish().is_err(), "two segments are missing");
        assert!(Layout::new(1, &SMALL, 0).is_none());
        assert!(Layout::new(1, &SMALL, MAX_PARITY + 1).is_none());
        assert_eq!(
            Layout::new(u64::MAX, &SMALL, 3).unwrap().parity_len(),
            Some(864_691_128_455_135_232)
        );
    }
}
