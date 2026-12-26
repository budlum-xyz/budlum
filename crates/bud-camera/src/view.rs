//! Where a picture stands in a photo: its corners, and the pixels under
//! every glyph.

use crate::{Picture, SIDE};

pub(crate) type Point = (f64, f64);

/// Corners in the order top left, top right, bottom right, bottom left.
pub(crate) type Quad = [Point; 4];

/// Pixels of one step of a finder.
pub(crate) const STEP: usize = 5;
/// White around a finder.
const APART: usize = 4;
/// From a picture's corner to its finder's middle.
pub(crate) const FINDER_AT: f64 = APART as f64 + 3.5 * STEP as f64;
/// The side of a finder and the white around it.
pub(crate) const FINDER_ROOM: usize = 2 * APART + 7 * STEP;

/// The four middles of what stands `inset` pixels from the corners of a
/// layout `side` pixels wide.
pub(crate) fn corners(side: usize, inset: f64) -> Quad {
    let far = side as f64 - inset;
    [(inset, inset), (far, inset), (far, far), (inset, far)]
}

/// Draw the finder whose room starts at `(x, y)`: the rings a QR code has.
pub(crate) fn draw_finder(p: &mut Picture, x: usize, y: usize) {
    p.fill(x, y, FINDER_ROOM, FINDER_ROOM, [255; 3]);
    for (ring, colour) in [(0, 0u8), (1, 255), (2, 0)] {
        let from = APART + ring * STEP;
        let side = (7 - 2 * ring) * STEP;
        p.fill(x + from, y + from, side, side, [colour; 3]);
    }
}

/// A plane seen from anywhere: maps points of the picture to the photo.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Plane([f64; 8]);

impl Plane {
    /// The plane that takes each point of `from` to the same one of `to`.
    pub(crate) fn between(from: &Quad, to: &Quad) -> Option<Self> {
        let mut m = [[0f64; 9]; 8];
        for (i, (&(x, y), &(u, v))) in from.iter().zip(to).enumerate() {
            m[2 * i] = [x, y, 1.0, 0.0, 0.0, 0.0, -x * u, -y * u, u];
            m[2 * i + 1] = [0.0, 0.0, 0.0, x, y, 1.0, -x * v, -y * v, v];
        }
        for c in 0..8 {
            let best = (c..8).max_by(|&a, &b| m[a][c].abs().total_cmp(&m[b][c].abs()))?;
            if m[best][c].abs() < 1e-9 {
                return None;
            }
            m.swap(c, best);
            let lead = m[c];
            for (r, row) in m.iter_mut().enumerate() {
                if r != c {
                    let f = row[c] / lead[c];
                    for (v, l) in row.iter_mut().zip(&lead).skip(c) {
                        *v -= f * l;
                    }
                }
            }
        }
        let mut out = [0f64; 8];
        for (i, o) in out.iter_mut().enumerate() {
            *o = m[i][8] / m[i][i];
        }
        out.iter().all(|v| v.is_finite()).then_some(Self(out))
    }

    pub(crate) fn at(&self, x: f64, y: f64) -> Point {
        let [a, b, c, d, e, f, g, h] = self.0;
        let w = g * x + h * y + 1.0;
        ((a * x + b * y + c) / w, (d * x + e * y + f) / w)
    }
}

/// The colour at a point between pixels; the edge past the picture.
pub(crate) fn sample(p: &Picture, (x, y): Point) -> [f32; 3] {
    // Pixel `i` covers `i..i + 1`, so its colour stands at `i + 1/2`.
    let clamp = |v: f64, n: usize| (v - 0.5).clamp(0.0, (n - 1) as f64);
    let (x, y) = (clamp(x, p.width), clamp(y, p.height));
    let (x0, y0) = (x as usize, y as usize);
    let (x1, y1) = ((x0 + 1).min(p.width - 1), (y0 + 1).min(p.height - 1));
    let (fx, fy) = ((x - x0 as f64) as f32, (y - y0 as f64) as f32);
    let [a, b, c, d] =
        [(x0, y0), (x1, y0), (x0, y1), (x1, y1)].map(|(x, y)| p.rgb[y * p.width + x]);
    std::array::from_fn(|i| {
        let top = f32::from(a[i]) * (1.0 - fx) + f32::from(b[i]) * fx;
        let low = f32::from(c[i]) * (1.0 - fx) + f32::from(d[i]) * fx;
        top * (1.0 - fy) + low * fy
    })
}

/// Brightness, and whether a pixel is darker than what stands around it.
struct Shades {
    width: usize,
    height: usize,
    dark: Vec<bool>,
}

impl Shades {
    fn of(p: &Picture) -> Self {
        let grey: Vec<u32> = p
            .rgb
            .iter()
            .map(|c| (u32::from(c[0]) * 2 + u32::from(c[1]) * 5 + u32::from(c[2])) / 8)
            .collect();
        // Sums of every rectangle from the corner: a mean in four steps.
        let row = p.width + 1;
        let mut sums = vec![0u64; row * (p.height + 1)];
        for y in 0..p.height {
            let mut line = 0u64;
            for x in 0..p.width {
                line += u64::from(grey[y * p.width + x]);
                sums[(y + 1) * row + x + 1] = sums[y * row + x + 1] + line;
            }
        }
        let reach = (p.width.min(p.height) / 24).max(8);
        let mut dark = Vec::with_capacity(grey.len());
        for y in 0..p.height {
            let (top, low) = (y.saturating_sub(reach), (y + reach + 1).min(p.height));
            for x in 0..p.width {
                let (left, right) = (x.saturating_sub(reach), (x + reach + 1).min(p.width));
                let sum = sums[low * row + right] + sums[top * row + left]
                    - sums[top * row + right]
                    - sums[low * row + left];
                let area = ((low - top) * (right - left)) as u64;
                dark.push(u64::from(grey[y * p.width + x]) * area < sum);
            }
        }
        Self {
            width: p.width,
            height: p.height,
            dark,
        }
    }

    fn dark(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.width + x]
    }

    /// The runs dark, light, dark, light, dark across `(x, y)` in one
    /// direction, when they are 1, 1, 3, 1 and 1 long: their middle and the
    /// length of all seven.
    fn across(&self, x: usize, y: usize, down: bool, most: usize) -> Option<(f64, f64)> {
        let (at, end) = if down {
            (y, self.height)
        } else {
            (x, self.width)
        };
        let look = |i: usize| {
            if down {
                self.dark(x, i)
            } else {
                self.dark(i, y)
            }
        };
        if !look(at) {
            return None;
        }
        let mut runs = [0usize; 5];
        let (mut low, mut high) = (at, at);
        for (k, want) in [(2, true), (1, false), (0, true)] {
            while low > 0 && look(low - 1) == want {
                low -= 1;
                runs[k] += 1;
                if runs[k] > most {
                    return None;
                }
            }
        }
        for (k, want) in [(2, true), (3, false), (4, true)] {
            while high + 1 < end && look(high + 1) == want {
                high += 1;
                runs[k] += 1;
                if runs[k] > 2 * most {
                    return None;
                }
            }
        }
        runs[2] += 1;
        fits(&runs).then_some(((low + high + 1) as f64 / 2.0, (high + 1 - low) as f64))
    }
}

/// Whether five runs are as one, one, three, one and one.
fn fits(runs: &[usize; 5]) -> bool {
    let all: usize = runs.iter().sum();
    if all < 9 || runs.contains(&0) {
        return false;
    }
    let step = all as f64 / 7.0;
    runs.iter().zip([1.0, 1.0, 3.0, 1.0, 1.0]).all(|(&r, w)| {
        let off = (r as f64 - w * step).abs();
        off <= step * if w > 1.0 { 1.0 } else { 0.6 }
    })
}

struct Found {
    x: f64,
    y: f64,
    size: f64,
    times: f64,
}

/// The finders of a picture somewhere in `p`, clockwise from the one nearest
/// its top left.
pub(crate) fn finders(p: &Picture) -> Option<Quad> {
    let s = Shades::of(p);
    let most = p.width.max(p.height) / 8;
    let mut found: Vec<Found> = Vec::new();
    for y in 0..s.height {
        let (mut runs, mut last) = ([0usize; 5], false);
        for x in 0..=s.width {
            let dark = x < s.width && s.dark(x, y);
            if x < s.width && dark == last {
                runs[4] += 1;
                continue;
            }
            // A run ended at `x`; a dark one may close the pattern.
            if last && fits(&runs) {
                let middle = x - runs[4] - runs[3] - runs[2].div_ceil(2);
                take(&s, &mut found, middle, y, most);
            }
            runs.rotate_left(1);
            runs[4] = 1;
            last = dark;
        }
    }
    // The heart of a finder is three sevenths of it, and every row through it
    // says so. Glyphs that look like one by chance do so in a few rows.
    found.retain(|f| f.times >= (0.3 * f.size).max(3.0));
    found.sort_by(|a, b| b.times.total_cmp(&a.times));
    found.truncate(16);
    best_four(&found)
}

fn take(s: &Shades, found: &mut Vec<Found>, x: usize, y: usize, most: usize) {
    let Some((cy, tall)) = s.across(x, y, true, most) else {
        return;
    };
    let Some((cx, wide)) = s.across(x, (cy as usize).min(s.height - 1), false, most) else {
        return;
    };
    if tall > wide * 1.5 || wide > tall * 1.5 {
        return;
    }
    let size = (tall + wide) / 2.0;
    let near = found
        .iter_mut()
        .find(|f| (f.x - cx).hypot(f.y - cy) < f.size / 4.0);
    if let Some(f) = near {
        let n = f.times + 1.0;
        for (old, new) in [(&mut f.x, cx), (&mut f.y, cy), (&mut f.size, size)] {
            *old += (new - *old) / n;
        }
        f.times = n;
    } else {
        found.push(Found {
            x: cx,
            y: cy,
            size,
            times: 1.0,
        });
    }
}

/// The four that span the widest quarter-turned square: a glyph that looks
/// like a finder stands inside it.
fn best_four(found: &[Found]) -> Option<Quad> {
    let mut best: Option<(f64, Quad)> = None;
    let n = found.len();
    for a in 0..n {
        for b in a + 1..n {
            for c in b + 1..n {
                for d in c + 1..n {
                    let four = [&found[a], &found[b], &found[c], &found[d]];
                    let sizes = four.map(|f| f.size);
                    let small = sizes.iter().copied().fold(f64::MAX, f64::min);
                    let large = sizes.iter().copied().fold(0.0, f64::max);
                    if large > small * 1.6 {
                        continue;
                    }
                    let quad = clockwise(four.map(|f| (f.x, f.y)));
                    let Some(area) = square_like(&quad) else {
                        continue;
                    };
                    if best.as_ref().is_none_or(|(most, _)| area > *most) {
                        best = Some((area, quad));
                    }
                }
            }
        }
    }
    best.map(|b| b.1)
}

fn clockwise(mut q: [Point; 4]) -> Quad {
    let mid = |f: fn(&Point) -> f64| q.iter().map(f).sum::<f64>() / 4.0;
    let (cx, cy) = (mid(|p| p.0), mid(|p| p.1));
    q.sort_by(|a, b| {
        let turn = |p: &Point| (p.1 - cy).atan2(p.0 - cx);
        turn(a).total_cmp(&turn(b))
    });
    let first = (0..4)
        .min_by(|&a, &b| (q[a].0 + q[a].1).total_cmp(&(q[b].0 + q[b].1)))
        .unwrap_or(0);
    q.rotate_left(first);
    q
}

/// The area of a quad that may be a square seen at an angle.
fn square_like(q: &Quad) -> Option<f64> {
    let mut area = 0.0;
    let (mut short, mut long) = (f64::MAX, 0f64);
    for i in 0..4 {
        let (a, b, c) = (q[i], q[(i + 1) % 4], q[(i + 2) % 4]);
        let turn = (b.0 - a.0) * (c.1 - b.1) - (b.1 - a.1) * (c.0 - b.0);
        let side = (b.0 - a.0).hypot(b.1 - a.1);
        let next = (c.0 - b.0).hypot(c.1 - b.1);
        if turn < 0.5 * side * next {
            return None;
        }
        short = short.min(side);
        long = long.max(side);
        area += a.0 * b.1 - b.0 * a.1;
    }
    (long < short * 1.8).then_some(area / 2.0)
}

/// The side of a small corner mark: a dark square in white, half as wide.
pub(crate) const MARK: usize = 20;

/// How much the photo around `(x, y)` looks like a mark `scale` times its
/// size: the white around it less the dark in it.
fn mark_score(p: &Picture, (x, y): Point, scale: f64) -> f32 {
    let grey = |dx: f64, dy: f64| {
        let c = sample(p, (x + dx * scale, y + dy * scale));
        // The darkest channel: a colour is no white.
        c[0].min(c[1]).min(c[2])
    };
    let bright = |dx: f64, dy: f64| {
        let c = sample(p, (x + dx * scale, y + dy * scale));
        c[0].max(c[1]).max(c[2])
    };
    let half = MARK as f64 / 2.0;
    let (ring, core) = (half * 0.8, half * 0.35);
    let mut score = 0.0;
    for i in -2i32..=2 {
        let t = f64::from(i) / 2.0 * ring;
        for (dx, dy) in [(t, -ring), (t, ring), (-ring, t), (ring, t)] {
            score += grey(dx, dy) / 20.0;
        }
    }
    for i in -1i32..=1 {
        for j in -1i32..=1 {
            score -= bright(f64::from(i) * core, f64::from(j) * core) / 9.0;
        }
    }
    score
}

/// The least a mark stands out by.
const STANDS_OUT: f32 = 60.0;

/// The mark within `reach` of `near`; between pixels, by the middle of the
/// places that look most like it.
fn mark_near(p: &Picture, near: Point, reach: f64, scale: f64) -> Option<(Point, f32)> {
    let mut best = (near, f32::MIN);
    let mut step = (MARK as f64 / 5.0 * scale).max(1.0);
    let mut span = reach;
    loop {
        let from = best.0;
        let n = (span / step).ceil() as i32;
        for i in -n..=n {
            for j in -n..=n {
                let at = (from.0 + f64::from(i) * step, from.1 + f64::from(j) * step);
                let score = mark_score(p, at, scale);
                if score > best.1 {
                    best = (at, score);
                }
            }
        }
        if step <= 0.3 {
            break;
        }
        span = step;
        step = (step / 3.0).max(0.25);
    }
    if best.1 < STANDS_OUT {
        return None;
    }
    // The dark square is even in every direction: its weight's middle is
    // finer than the search.
    let (mut sum, mut x, mut y) = (0f64, 0f64, 0f64);
    let half = MARK as f64 / 2.0 * 0.85 * scale;
    let n = 12;
    for i in -n..=n {
        for j in -n..=n {
            let (dx, dy) = (
                f64::from(i) / f64::from(n) * half,
                f64::from(j) / f64::from(n) * half,
            );
            let c = sample(p, (best.0 .0 + dx, best.0 .1 + dy));
            let w = f64::from(255.0 - (c[0] + c[1] + c[2]) / 3.0);
            sum += w;
            x += w * dx;
            y += w * dy;
        }
    }
    let shift = if sum > 0.0 {
        (x / sum, y / sum)
    } else {
        (0.0, 0.0)
    };
    Some(((best.0 .0 + shift.0, best.0 .1 + shift.1), best.1))
}

/// The marks of a picture that stood at `last` in the photo before.
pub(crate) fn follow_marks(p: &Picture, last: &Quad, scale: f64) -> Option<Quad> {
    let mut out = *last;
    for corner in &mut out {
        *corner = mark_near(p, *corner, MARK as f64 * 0.8 * scale, scale)?.0;
    }
    square_like(&out).map(|_| out)
}

/// The marks of a picture nobody has seen yet: the best one in every quarter
/// of the photo, at the size that fits all four.
pub(crate) fn find_marks(p: &Picture) -> Option<Quad> {
    let short = p.width.min(p.height) as f64;
    let mut best: Option<(f32, Quad)> = None;
    for part in [1.0, 0.9, 0.8, 0.7, 0.6] {
        let scale = short / SIDE as f64 * part;
        let (w, h) = (p.width as f64 / 4.0, p.height as f64 / 4.0);
        let middles = [(w, h), (3.0 * w, h), (3.0 * w, 3.0 * h), (w, 3.0 * h)];
        let mut quad = middles;
        let mut least = f32::MAX;
        for (corner, middle) in quad.iter_mut().zip(middles) {
            let Some((at, score)) = mark_near(p, middle, w.max(h), scale) else {
                least = f32::MIN;
                break;
            };
            *corner = at;
            least = least.min(score);
        }
        if least > best.as_ref().map_or(0.0, |b| b.0) && square_like(&quad).is_some() {
            best = Some((least, quad));
        }
    }
    best.map(|b| b.1)
}
