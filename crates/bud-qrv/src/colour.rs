//! Many QR symbols in one coloured scene.
//!
//! Every cell of a scene is one colour, and every symbol of the scene owns
//! one bit of that colour's code. Which symbol owns which bit is fixed here,
//! so neither the scene nor the text under it says so. A screen's colour has
//! twenty-four bits: twenty-four symbols go in one scene, every one of the
//! 16 777 216 ways they can fall on a cell has a colour of its own, and no
//! two ways share one.
//!
//! Lines of three, six and nine symbols keep the colours far enough apart
//! for a camera: one, two or three bits a channel, neighbouring tones one
//! symbol apart.
//!
//! All symbols are drawn together, eight cells and eight symbols at a time.

use crate::qr::{Layouts, QrError};

/// The most symbols of a scene.
pub const MOST: usize = 24;
/// The lines there are: so many symbols in one scene.
pub const LINES: [usize; 5] = [1, 3, 6, 9, MOST];

/// The tones of one channel by the symbols that are dark there: with one, two
/// and three symbols. The steps open towards the dark, where cameras mix
/// tones up first.
const TONES: [&[u8]; 3] = [
    &[255, 0],
    &[255, 195, 121, 0],
    &[255, 230, 176, 204, 109, 66, 144, 0],
];

/// How a line colours its cells.
#[derive(Debug, Clone)]
pub struct Line {
    count: usize,
    /// The symbol of every bit of a channel, 255 for none.
    owner: [[u8; 8]; 3],
    /// The tone of a channel by its dark symbols, and back.
    tone: [u8; 256],
    dark: [u8; 256],
}

impl Line {
    /// The line of `count` symbols. `None` where there is no such line.
    #[must_use]
    pub fn new(count: usize) -> Option<Self> {
        if !LINES.contains(&count) {
            return None;
        }
        let mut owner = [[255u8; 8]; 3];
        let (mut tone, mut dark) = ([0u8; 256], [0u8; 256]);
        match count {
            1 => {
                // Every channel says the same.
                owner.iter_mut().for_each(|o| o[0] = 0);
            }
            MOST => {
                // The first symbols own the strongest bits: one of the red,
                // one of the green, one of the blue, and again.
                for k in 0..MOST {
                    owner[k % 3][7 - k / 3] = k as u8;
                }
            }
            _ => {
                let each = count / 3;
                for k in 0..count {
                    owner[k / each][k % each] = k as u8;
                }
            }
        }
        if count == MOST {
            for v in 0..=255u8 {
                tone[usize::from(v)] = !v;
                dark[usize::from(v)] = !v;
            }
        } else {
            let tones = TONES[(count / 3).max(1) - 1];
            for v in 0..256 {
                tone[v] = tones[v % tones.len()];
                // The nearest tone.
                let far = |t: &u8| (i32::from(*t) - v as i32).abs();
                let near = tones.iter().enumerate().min_by_key(|t| far(t.1));
                dark[v] = near.map_or(0, |t| t.0 as u8);
            }
        }
        Some(Self {
            count,
            owner,
            tone,
            dark,
        })
    }

    /// Symbols in a scene.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// The colour of a cell where the symbols in `dark`, one bit for each, are
    /// dark.
    #[must_use]
    pub fn colour(&self, dark: u32) -> [u8; 3] {
        self.owner.map(|owner| {
            let bits = owner.iter().enumerate().fold(0usize, |v, (b, &k)| {
                v | usize::from(k != 255 && dark >> k & 1 == 1) << b
            });
            self.tone[bits]
        })
    }

    /// Draw the scene of `payloads`, at most as many as the line has symbols.
    /// Gives its side and four bytes a cell: red, green, blue and 255. A
    /// symbol that is missing leaves its bit light.
    ///
    /// # Errors
    ///
    /// [`QrError::TooLong`].
    pub fn draw(
        &self,
        payloads: &[&[u8]],
        layouts: &mut Layouts,
    ) -> Result<(usize, Vec<u8>), QrError> {
        let payloads = &payloads[..payloads.len().min(self.count)];
        let longest = payloads.iter().map(|p| p.len()).max().unwrap_or(0);
        let version = crate::qr::version_for(longest).ok_or(QrError::TooLong(longest))?;
        let layout = layouts.get(version)?;
        let streams = payloads
            .iter()
            .map(|p| layout.stream(p))
            .collect::<Result<Vec<_>, _>>()?;
        let side = layout.side();
        // What stands in every symbol, in the bits that have one.
        let there = self.owner.map(|owner| {
            owner.iter().enumerate().fold(0u8, |v, (b, &k)| {
                v | u8::from(usize::from(k) < payloads.len()) << b
            })
        });
        let mut out = vec![255u8; side * side * 4];
        for (cell, &dark) in out.as_chunks_mut::<4>().0.iter_mut().zip(layout.base()) {
            for c in 0..3 {
                cell[c] = self.tone[usize::from(if dark == 1 { there[c] } else { 0 })];
            }
        }
        for (i, cells) in layout.cells().iter().enumerate() {
            for c in 0..3 {
                let mut rows = [0u8; 8];
                for (row, &k) in rows.iter_mut().zip(&self.owner[c]) {
                    *row = streams.get(usize::from(k)).map_or(0, |s| s[i]);
                }
                let bits = turn(rows);
                for (q, &at) in cells.iter().enumerate() {
                    let at = at as usize;
                    let flip = if layout.base()[at] == 1 { there[c] } else { 0 };
                    out[at * 4 + c] = self.tone[usize::from(bits[7 - q] ^ flip)];
                }
            }
        }
        Ok((side, out))
    }

    /// Read a scene of `side` cells, four bytes a cell: the payloads of its
    /// symbols, in order, and how many codewords were repaired.
    ///
    /// # Errors
    ///
    /// [`QrError`] where a symbol before the last does not read.
    pub fn read(
        &self,
        side: usize,
        cells: &[u8],
        layouts: &mut Layouts,
    ) -> Result<(Vec<Vec<u8>>, usize), QrError> {
        let version = side.checked_sub(17).filter(|v| v % 4 == 0).map(|v| v / 4);
        let layout = layouts.get(version.ok_or(QrError::Side(side))?)?;
        if cells.len() != side * side * 4 {
            return Err(QrError::Side(side));
        }
        let dark = |at: usize, c: usize| self.dark[usize::from(cells[at * 4 + c])];
        // The first module of a corner square is dark in every symbol there is.
        let there = [0, 1, 2].map(|c| dark(0, c));
        let mut streams: Vec<Vec<u8>> = Vec::new();
        for k in 0..self.count {
            let own = |c: usize| {
                (0..8)
                    .find(|&b| usize::from(self.owner[c][b]) == k)
                    .map(|b| (c, b))
            };
            let Some((c, b)) = (0..3).find_map(own) else {
                break;
            };
            if there[c] >> b & 1 == 0 {
                break;
            }
            streams.push(vec![0; layout.cells().len()]);
        }
        for (i, at) in layout.cells().iter().enumerate() {
            for c in 0..3 {
                let mut bits = [0u8; 8];
                for (q, &at) in at.iter().enumerate() {
                    let at = at as usize;
                    let flip = if layout.base()[at] == 1 { there[c] } else { 0 };
                    bits[7 - q] = dark(at, c) ^ flip;
                }
                let rows = turn(bits);
                for (&row, &k) in rows.iter().zip(&self.owner[c]) {
                    if let Some(s) = streams.get_mut(usize::from(k)) {
                        s[i] = row;
                    }
                }
            }
        }
        let mut repaired = 0;
        let mut out = Vec::with_capacity(streams.len());
        for s in streams {
            let (payload, n) = layout.payload(s)?;
            repaired += n;
            out.push(payload);
        }
        Ok((out, repaired))
    }
}

/// Turn eight rows of eight bits into eight columns: bit `r` of row `c` of
/// the answer is bit `c` of row `r`.
#[inline(always)]
fn turn(rows: [u8; 8]) -> [u8; 8] {
    let mut x = u64::from_le_bytes(rows);
    let t = (x ^ (x >> 7)) & 0x00AA_00AA_00AA_00AA;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_CCCC_0000_CCCC;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_F0F0_F0F0;
    x ^= t ^ (t << 28);
    x.to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payloads(count: usize, len: usize) -> Vec<Vec<u8>> {
        let mut x = 0x2545_F491u32;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        };
        (0..count)
            .map(|_| (0..len).map(|_| next()).collect())
            .collect()
    }

    #[test]
    fn every_fall_has_a_colour_of_its_own() {
        for count in LINES {
            let line = Line::new(count).unwrap();
            let mut seen = vec![0u64; 1 << 18];
            for dark in 0..1u32 << count {
                let [r, g, b] = line.colour(dark).map(usize::from);
                let at = r << 16 | g << 8 | b;
                assert_eq!(seen[at >> 6] >> (at & 63) & 1, 0, "{count}: {dark}");
                seen[at >> 6] |= 1 << (at & 63);
            }
        }
        // All dark is black, none is white.
        let line = Line::new(MOST).unwrap();
        assert_eq!(line.colour((1 << MOST) - 1), [0; 3]);
        assert_eq!(line.colour(0), [255; 3]);
    }

    #[test]
    fn the_camera_lines_keep_their_colours() {
        // The sums of the tables the camera pages were measured with.
        for (count, sum) in [(3usize, 3144072452), (6, 1632177328), (9, 194253312)] {
            let line = Line::new(count).unwrap();
            let h = (0..1u32 << count)
                .flat_map(|n| line.colour(n))
                .fold(0u32, |h, v| h.wrapping_mul(31).wrapping_add(u32::from(v)));
            assert_eq!(h, sum, "{count}");
        }
    }

    #[test]
    fn scenes_come_back_and_hold_the_plain_symbols() {
        let mut layouts = Layouts::default();
        for count in LINES {
            let line = Line::new(count).unwrap();
            for have in [1, count.div_ceil(2), count] {
                let all = payloads(have, 2_937);
                let refs: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
                let (side, scene) = line.draw(&refs, &mut layouts).unwrap();
                assert_eq!(
                    line.read(side, &scene, &mut layouts).unwrap(),
                    (all.clone(), 0)
                );
                // Every cell is the colour of the symbols drawn one by one.
                let plain: Vec<_> = all.iter().map(|p| layouts.draw(p).unwrap()).collect();
                for at in 0..side * side {
                    let dark = plain
                        .iter()
                        .enumerate()
                        .fold(0u32, |v, (k, s)| v | u32::from(s.modules[at]) << k);
                    assert_eq!(scene[at * 4..at * 4 + 3], line.colour(dark));
                }
            }
        }
    }

    #[test]
    fn harm_is_repaired() {
        let mut layouts = Layouts::default();
        let line = Line::new(MOST).unwrap();
        let all = payloads(MOST, 2_937);
        let refs: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        let (side, mut scene) = line.draw(&refs, &mut layouts).unwrap();
        for i in 0..300 {
            let at = (i * 7_919) % (side * side - 200) + 100;
            scene[at * 4 + i % 3] ^= 0x55;
        }
        let (back, repaired) = line.read(side, &scene, &mut layouts).unwrap();
        assert!(repaired > 0);
        assert!(back == all);
    }
}
