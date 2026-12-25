//! KIK1, the light an edit lays over its clips: leaks and flicker, kept as a
//! coarse grid for every frame. Also the residual, what the drawing missed.
//!
//! A frame is made in three steps: the timeline draws it, [`Light::shine`]
//! lights it, and [`add_residual`] puts back what the drawing missed.

use super::{cubic, Picture, Refusal, MAX_FRAMES};

/// Cells of the grid along the short side of the picture and the long one.
pub const SHORT: usize = 9;
pub const LONG: usize = 16;
pub const CELLS: usize = SHORT * LONG;
/// The furthest a cell moves the light, in half steps of 10 bits.
pub const MOST_LIGHT: i16 = 2_046;
/// Bytes before the cells: the name, the first frame and the count.
pub const HEAD: usize = 12;

/// Y, U and V of every cell of one frame, row by row, in half steps.
pub type Grid = [[i16; CELLS]; 3];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Light {
    /// The first frame it lies over; it has a grid for every frame from there.
    pub first: u32,
    pub grids: Vec<Grid>,
}

/// What the drawing missed, as the residual video carries it: half of the
/// difference, around 512. Half, because a black letter over a bright sky lies
/// further from the drawing than 512.
pub fn residual(goal: &Picture, drawing: &Picture) -> Result<Picture, Refusal> {
    if (goal.w, goal.h) != (drawing.w, drawing.h) {
        return Err(Refusal::Bounds);
    }
    let mut left = goal.clone();
    for (g, d) in left.p.iter_mut().flatten().zip(drawing.p.iter().flatten()) {
        *g = (512 + ((i32::from(*g) - i32::from(*d)) >> 1)) as u16;
    }
    Ok(left)
}

/// Puts back what the drawing missed.
pub fn add_residual(canvas: &mut Picture, residual: &Picture) -> Result<(), Refusal> {
    if (canvas.w, canvas.h) != (residual.w, residual.h) {
        return Err(Refusal::Bounds);
    }
    for (o, r) in canvas
        .p
        .iter_mut()
        .flatten()
        .zip(residual.p.iter().flatten())
    {
        *o = (i32::from(*o) + 2 * (i32::from(*r) - 512)).clamp(0, 1023) as u16;
    }
    Ok(())
}

/// For every one of `n` samples the cells it lies between and their weights:
/// a cubic with a = -1/2, in steps of 1/1 024 of a cell.
fn between(n: usize, cells: usize) -> Vec<([usize; 4], [i32; 4])> {
    (0..n as i64)
        .map(|x| {
            let at = (2 * x + 1) * cells as i64 * 1024 / (2 * n as i64) - 512;
            let near = [-1, 0, 1, 2].map(|i| ((at >> 10) + i).clamp(0, cells as i64 - 1) as usize);
            (near, cubic(at & 1023, 1024, 2))
        })
        .collect()
}

impl Light {
    /// Adds the light of this frame to the drawing.
    pub fn shine(&self, canvas: &mut Picture, frame: u32) {
        let Some(grid) = frame
            .checked_sub(self.first)
            .and_then(|i| self.grids.get(i as usize))
        else {
            return;
        };
        let (across, down) = if canvas.w > canvas.h {
            (LONG, SHORT)
        } else {
            (SHORT, LONG)
        };
        let half = (canvas.w.div_ceil(2), canvas.h.div_ceil(2));
        for ((plane, cells), (w, h)) in
            canvas
                .p
                .iter_mut()
                .zip(grid)
                .zip([(canvas.w, canvas.h), half, half])
        {
            let columns = between(w, across);
            let rows: Vec<Vec<i32>> = cells
                .chunks_exact(across)
                .map(|row| {
                    columns
                        .iter()
                        .map(|(i, k)| (0..4).map(|j| i32::from(row[i[j]]) * k[j]).sum())
                        .collect()
                })
                .collect();
            for (line, (i, k)) in plane.chunks_exact_mut(w).zip(between(h, down)) {
                for (x, o) in line.iter_mut().enumerate() {
                    let sum: i64 = (0..4)
                        .map(|j| i64::from(rows[i[j]][x]) * i64::from(k[j]))
                        .sum();
                    *o = (i64::from(*o) + ((sum + (1 << 24)) >> 25)).clamp(0, 1023) as u16;
                }
            }
        }
    }

    /// `KIK1`, the first frame and the count; then every cell as differences
    /// from frame to frame, low bytes before high bytes, all of Y before U and
    /// V.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = [
            &b"KIK1"[..],
            &self.first.to_le_bytes(),
            &(self.grids.len() as u32).to_le_bytes(),
        ]
        .concat();
        for (cell, byte) in (0..3 * CELLS).flat_map(|c| [(c, 0), (c, 1)]) {
            let mut before = 0i16;
            for g in &self.grids {
                let v = g[cell / CELLS][cell % CELLS];
                o.push(v.wrapping_sub(before).to_le_bytes()[byte]);
                before = v;
            }
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, Refusal> {
        if b.len() < HEAD || &b[..4] != b"KIK1" {
            return Err(Refusal::Shape);
        }
        let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("4"));
        let (first, count) = (word(4), word(8));
        if first >= MAX_FRAMES || count == 0 || count > MAX_FRAMES {
            return Err(Refusal::Bounds);
        }
        let n = count as usize;
        if b.len() != HEAD + 6 * CELLS * n {
            return Err(Refusal::Shape);
        }
        let mut grids: Vec<Grid> = vec![[[0; CELLS]; 3]; n];
        for (cell, planes) in b[HEAD..].chunks_exact(2 * n).enumerate() {
            let mut v = 0i16;
            for (i, g) in grids.iter_mut().enumerate() {
                v = v.wrapping_add(i16::from_le_bytes([planes[i], planes[n + i]]));
                if !(-MOST_LIGHT..=MOST_LIGHT).contains(&v) {
                    return Err(Refusal::Bounds);
                }
                g[cell / CELLS][cell % CELLS] = v;
            }
        }
        Ok(Self { first, grids })
    }
}
