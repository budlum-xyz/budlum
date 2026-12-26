//! The reference scene mode: the colours are taught once, and every scene
//! after that is all data.
//!
//! A session shows a lock scene with four finders, then twice as many pilot
//! scenes as it has colours. What each cell of a pilot shows follows from the
//! session's seed, and over the pilots every cell shows every colour twice.
//! The receiver keeps, of every cell, how it shows every colour at that place
//! of the screen and that place of the lens, evened out over the cells
//! beside it. A data scene is read against that: it has no finder, no timing
//! and no strip, only a small mark in every corner to follow the hand by. A
//! data scene whose checks hold is one more lesson. The lesson is repeated
//! every [`BETWEEN`] data scenes, and who comes late starts from the colours
//! it can tell apart.

use crate::channel::bell;
use crate::code::{Code, Noise, Spelling};
use crate::glyph::palette;
use crate::view::{
    corners, draw_finder, find_marks, finders, follow_marks, sample, Plane, Quad, FINDER_AT,
    FINDER_ROOM, MARK,
};
use crate::{CameraError, Picture, SIDE};

/// Data scenes between two lessons.
pub const BETWEEN: usize = 64;
/// Cells over which what was learned is evened out.
const EVEN: f64 = 2.0;
/// What the lessons before one scene still weigh after it.
const KEEP: f32 = 0.9;
/// How much of a scene's spread may stand inside its groups for it to be a
/// pilot: a pilot's groups are of one colour each, data's are of all.
const OF_ONE: f32 = 0.5;

/// What the sender and the receiver of a session agree on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Session {
    /// What the pilots are drawn from.
    pub seed: u64,
    /// Pixels of a cell's side.
    pub cell_px: u8,
    /// Colours: 2, 4, 8, 27 or 64.
    pub colours: u8,
    /// Check bytes in every 255.
    pub ecc: u8,
}

/// A scene of a session, by what it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    /// Four finders on white.
    Lock,
    /// Pilot `k`.
    Pilot(usize),
    /// Data scene `i`.
    Data(usize),
}

impl Session {
    /// The session the bench sets beside [`crate::glyph::CANDIDATES`].
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            seed,
            cell_px: 4,
            colours: 8,
            ecc: 32,
        }
    }

    /// Pilot scenes of one lesson.
    #[must_use]
    pub const fn pilots(&self) -> usize {
        2 * self.colours as usize
    }

    /// What the `i`-th picture of the session is.
    #[must_use]
    pub const fn scene(&self, i: usize) -> Scene {
        let lesson = 1 + self.pilots();
        let (round, at) = (i / (lesson + BETWEEN), i % (lesson + BETWEEN));
        match at {
            0 => Scene::Lock,
            _ if at < lesson => Scene::Pilot(at - 1),
            _ => Scene::Data(round * BETWEEN + at - lesson),
        }
    }

    /// Pictures that show `scenes` data scenes.
    #[must_use]
    pub const fn pictures(&self, scenes: usize) -> usize {
        scenes + scenes.div_ceil(BETWEEN) * (1 + self.pilots())
    }

    /// Bytes of frames one data scene carries.
    #[must_use]
    pub fn room(&self) -> usize {
        self.code().map_or(0, |c| c.0.room())
    }

    /// Cells that carry data, and all there are.
    #[must_use]
    pub fn cells(&self) -> (usize, usize) {
        let n = self.across();
        let corner = self.corner();
        (n * n - 4 * corner * corner, n * n)
    }

    fn across(&self) -> usize {
        SIDE / usize::from(self.cell_px.max(1))
    }

    /// Cells of a mark's side.
    fn corner(&self) -> usize {
        MARK.div_ceil(usize::from(self.cell_px.max(1)))
    }

    fn side(&self) -> usize {
        self.across() * usize::from(self.cell_px)
    }

    fn code(&self) -> Option<(Code, Spelling)> {
        let known = matches!(self.colours, 2 | 4 | 8 | 27 | 64);
        if !known || !(2..=32).contains(&self.cell_px) {
            return None;
        }
        let spelling = Spelling::new(usize::from(self.colours))?;
        let code = Code::new(spelling.bytes(self.cells().0), usize::from(self.ecc))?;
        Some((code, spelling))
    }

    fn is_mark(&self, cell: usize) -> bool {
        let (n, corner) = (self.across(), self.corner());
        let edge = |v: usize| v < corner || v >= n - corner;
        edge(cell % n) && edge(cell / n)
    }

    /// The group of every cell in one half of the pilots: its members show
    /// one colour in every pilot of that half.
    fn groups(&self, half: usize) -> Vec<usize> {
        let mut noise = Noise::new(self.seed.wrapping_add(half as u64).rotate_left(17));
        let n = self.across();
        (0..n * n)
            .map(|_| noise.below(usize::from(self.colours)))
            .collect()
    }

    /// The colour of group `group` in pilot `k`.
    fn shown(&self, group: usize, k: usize) -> usize {
        (group + k) % usize::from(self.colours)
    }

    fn paint(&self, colour_of: impl Fn(usize) -> usize) -> Picture {
        let (n, t) = (self.across(), usize::from(self.cell_px));
        let mut p = Picture::plain(SIDE, SIDE, [255; 3]);
        for cell in (0..n * n).filter(|c| !self.is_mark(*c)) {
            let rgb = palette(self.colours, colour_of(cell));
            p.fill(cell % n * t, cell / n * t, t, t, rgb);
        }
        let far = self.side() - MARK;
        for (x, y) in [(0, 0), (far, 0), (far, far), (0, far)] {
            p.fill(x + MARK / 4, y + MARK / 4, MARK / 2, MARK / 2, [0; 3]);
        }
        p
    }

    /// The lock scene.
    #[must_use]
    pub fn lock(&self) -> Picture {
        let mut p = Picture::plain(SIDE, SIDE, [255; 3]);
        let far = self.side().saturating_sub(FINDER_ROOM);
        for (x, y) in [(0, 0), (far, 0), (far, far), (0, far)] {
            draw_finder(&mut p, x, y);
        }
        p
    }

    /// Pilot scene `k`.
    #[must_use]
    pub fn pilot(&self, k: usize) -> Picture {
        let groups = self.groups(k / usize::from(self.colours.max(1)) % 2);
        self.paint(|cell| self.shown(groups[cell], k))
    }

    /// The data scene of `frames`, all of one length.
    ///
    /// # Errors
    ///
    /// [`CameraError::Profile`] and [`CameraError::TooMuch`].
    pub fn data(&self, frames: &[Vec<u8>]) -> Result<Picture, CameraError> {
        let (code, spelling) = self.code().ok_or(CameraError::Profile)?;
        let bytes = code.write(frames).ok_or(CameraError::TooMuch)?;
        let colours = self.laid(&spelling.write(&bytes, self.cells().0));
        Ok(self.paint(|cell| colours[cell]))
    }

    /// Colours of the data cells, laid over the whole grid.
    fn laid(&self, colours: &[usize]) -> Vec<usize> {
        let mut next = colours.iter().copied();
        (0..self.across().pow(2))
            .map(|cell| {
                if self.is_mark(cell) {
                    0
                } else {
                    next.next().unwrap_or(0)
                }
            })
            .collect()
    }
}

/// What a receiver made of one photo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// The lock scene: the picture's place is known.
    Lock,
    /// A pilot: the colours are known better.
    Pilot(usize),
    /// A data scene: its frames, and the bytes repaired in it.
    Frames(Vec<Vec<u8>>, usize),
}

/// Who watches a session.
#[derive(Debug, Clone)]
pub struct Receiver {
    session: Session,
    code: Code,
    spelling: Spelling,
    groups: [Vec<usize>; 2],
    /// Where the marks stood in the last photo that was read.
    place: Option<Quad>,
    /// Of every cell and colour: the sum of what was seen, and its weight.
    lessons: Vec<[f32; 4]>,
    /// [`Self::lessons`] evened out; empty when they changed since.
    reference: Vec<[f32; 3]>,
    taught: bool,
}

impl Receiver {
    /// A receiver of `session` that has seen nothing.
    ///
    /// # Errors
    ///
    /// [`CameraError::Profile`].
    pub fn new(session: Session) -> Result<Self, CameraError> {
        let (code, spelling) = session.code().ok_or(CameraError::Profile)?;
        let cells = session.cells().1;
        Ok(Self {
            session,
            code,
            spelling,
            groups: [session.groups(0), session.groups(1)],
            place: None,
            lessons: vec![[0.0; 4]; cells * usize::from(session.colours)],
            reference: Vec::new(),
            taught: false,
        })
    }

    /// Look at one photo.
    ///
    /// # Errors
    ///
    /// [`CameraError`] when nothing is read from it; the next photo may.
    pub fn see(&mut self, p: &Picture) -> Result<Seen, CameraError> {
        if !p.is_sound() {
            return Err(CameraError::Picture);
        }
        if let Some(place) = self.lock_in(p) {
            self.place = Some(place);
            return Ok(Seen::Lock);
        }
        let place = self
            .place
            .and_then(|last| follow_marks(p, &last, self.scale(&last)))
            .or_else(|| find_marks(p))
            .ok_or(CameraError::NoCorners)?;
        let colours = self.look(p, &place).ok_or(CameraError::NoCorners)?;
        if let Some(k) = self.pilot_in(&colours) {
            self.place = Some(place);
            let half = k / usize::from(self.session.colours) % 2;
            let shown: Vec<usize> = self.groups[half]
                .iter()
                .map(|&g| self.session.shown(g, k))
                .collect();
            self.learn(&colours, &shown);
            self.taught = true;
            return Ok(Seen::Pilot(k));
        }
        let read = if self.taught {
            self.even_out();
            self.spelled(&self.told(&colours, &self.reference))
        } else {
            None
        };
        // Nobody taught this receiver, or the light changed too much since.
        let read = read.or_else(|| self.spelled(&self.told_apart(&colours)?));
        let (frames, repaired, meant) = read.ok_or(CameraError::Unreadable)?;
        self.place = Some(place);
        let glyphs = self.spelling.write(&meant, self.session.cells().0);
        self.learn(&colours, &self.session.laid(&glyphs));
        self.taught = true;
        Ok(Seen::Frames(frames, repaired))
    }

    /// Photo pixels for one of the picture's.
    fn scale(&self, place: &Quad) -> f64 {
        let far = self.session.side() - MARK;
        (place[1].0 - place[0].0).hypot(place[1].1 - place[0].1) / far as f64
    }

    /// Where the marks of the scenes to come will stand, from a lock scene.
    fn lock_in(&self, p: &Picture) -> Option<Quad> {
        // A lock scene is white almost everywhere: no other scene is, and
        // the search for finders is the slowest step there is.
        let steps = 40;
        let mut white = 0;
        for i in steps / 4..steps * 3 / 4 {
            for j in steps / 4..steps * 3 / 4 {
                let c = p.rgb[p.height * i / steps * p.width + p.width * j / steps];
                let (low, high) = (c[0].min(c[1]).min(c[2]), c[0].max(c[1]).max(c[2]));
                white += usize::from(low > 90 && high - low < 40);
            }
        }
        if white * 10 < steps * steps / 4 * 9 {
            return None;
        }
        let seen = finders(p)?;
        let side = self.session.side();
        let plane = Plane::between(&corners(side, FINDER_AT), &seen)?;
        Some(corners(side, MARK as f64 / 2.0).map(|(x, y)| plane.at(x, y)))
    }

    /// The colour of every cell: the mean of its middle.
    fn look(&self, p: &Picture, place: &Quad) -> Option<Vec<[f32; 3]>> {
        let side = self.session.side();
        let plane = Plane::between(&corners(side, MARK as f64 / 2.0), place)?;
        let (n, t) = (self.session.across(), f64::from(self.session.cell_px));
        Some(
            (0..n * n)
                .map(|cell| {
                    let mut sum = [0f32; 3];
                    for (dx, dy) in [(0.35, 0.35), (0.65, 0.35), (0.35, 0.65), (0.65, 0.65)] {
                        let at =
                            plane.at(((cell % n) as f64 + dx) * t, ((cell / n) as f64 + dy) * t);
                        let c = sample(p, at);
                        (0..3).for_each(|i| sum[i] += c[i] / 4.0);
                    }
                    sum
                })
                .collect(),
        )
    }

    /// Which pilot these cells show, if they show one: the cells of a group
    /// look alike, and the groups look like the colours of that pilot.
    fn pilot_in(&self, cells: &[[f32; 3]]) -> Option<usize> {
        let m = usize::from(self.session.colours);
        for (half, groups) in self.groups.iter().enumerate() {
            let (means, inside) = spread(cells, groups, m, |c| self.session.is_mark(c));
            let (_, all) = spread(cells, &vec![0; cells.len()], 1, |c| self.session.is_mark(c));
            if inside >= OF_ONE * all {
                continue;
            }
            // The turn whose colours the groups follow best, whatever the
            // light: a correlation of every channel.
            let fit = |k: usize| -> f32 {
                (0..3)
                    .map(|c| {
                        let want = |g: usize| {
                            f32::from(palette(self.session.colours, self.session.shown(g, k))[c])
                        };
                        let mean = |f: &dyn Fn(usize) -> f32| (0..m).map(f).sum::<f32>() / m as f32;
                        let got = mean(&|g| means[g][c]);
                        let due = mean(&want);
                        (0..m)
                            .map(|g| (means[g][c] - got) * (want(g) - due))
                            .sum::<f32>()
                    })
                    .sum()
            };
            let best = (0..m).max_by(|&a, &b| fit(a).total_cmp(&fit(b)))?;
            return Some(half * m + best);
        }
        None
    }

    fn learn(&mut self, cells: &[[f32; 3]], shown: &[usize]) {
        let m = usize::from(self.session.colours);
        self.lessons.iter_mut().flatten().for_each(|v| *v *= KEEP);
        for (cell, (seen, &colour)) in cells.iter().zip(shown).enumerate() {
            if self.session.is_mark(cell) {
                continue;
            }
            let lesson = &mut self.lessons[cell * m + colour];
            (0..3).for_each(|i| lesson[i] += seen[i]);
            lesson[3] += 1.0;
        }
        self.reference.clear();
    }

    fn even_out(&mut self) {
        if self.reference.is_empty() {
            let n = self.session.across();
            let m = usize::from(self.session.colours);
            self.reference = evened(&self.lessons, n, m, EVEN);
        }
    }

    /// The nearest colour of every cell that carries data.
    fn told(&self, cells: &[[f32; 3]], reference: &[[f32; 3]]) -> Vec<usize> {
        let m = usize::from(self.session.colours);
        cells
            .iter()
            .zip(reference.chunks_exact(m))
            .enumerate()
            .filter(|(cell, _)| !self.session.is_mark(*cell))
            .map(|(_, (seen, known))| near(seen, known))
            .collect()
    }

    fn spelled(&self, colours: &[usize]) -> Option<(Vec<Vec<u8>>, usize, Vec<u8>)> {
        self.code.read(&self.spelling.read(colours))
    }

    /// The colours of a scene nothing is known of: groups of what looks
    /// alike, started from where the colours should lie between the darkest
    /// and the brightest, then followed from place to place as the light
    /// changes over the picture.
    fn told_apart(&self, cells: &[[f32; 3]]) -> Option<Vec<usize>> {
        let (n, m) = (self.session.across(), usize::from(self.session.colours));
        let mut ends = [(0f32, 0f32); 3];
        for (c, end) in ends.iter_mut().enumerate() {
            let mut all: Vec<f32> = cells.iter().map(|v| v[c]).collect();
            all.sort_by(f32::total_cmp);
            *end = (
                *all.get(all.len() / 50)?,
                *all.get(all.len() - 1 - all.len() / 50)?,
            );
        }
        let mut groups: Vec<[f32; 3]> = (0..m)
            .map(|i| {
                let p = palette(self.session.colours, i);
                std::array::from_fn(|c| {
                    ends[c].0 + (ends[c].1 - ends[c].0) * f32::from(p[c]) / 255.0
                })
            })
            .collect();
        let mut own: Vec<usize> = Vec::new();
        for _ in 0..8 {
            own = cells.iter().map(|c| near(c, &groups)).collect();
            let (means, _) = spread(cells, &own, m, |c| self.session.is_mark(c));
            for (g, mean) in groups.iter_mut().zip(means) {
                if mean[0].is_finite() {
                    *g = mean;
                }
            }
        }
        // The light of a corner is not that of the middle.
        let wide = n as f64 / 16.0;
        for _ in 0..4 {
            let mut lessons = vec![[0f32; 4]; cells.len() * m];
            for (cell, (seen, &g)) in cells.iter().zip(&own).enumerate() {
                for (i, known) in groups.iter().enumerate() {
                    // A colour that is not near still has a place.
                    let lesson = &mut lessons[cell * m + i];
                    (0..3).for_each(|c| lesson[c] += known[c] * 1e-4);
                    lesson[3] += 1e-4;
                }
                if !self.session.is_mark(cell) {
                    let lesson = &mut lessons[cell * m + g];
                    (0..3).for_each(|c| lesson[c] += seen[c]);
                    lesson[3] += 1.0;
                }
            }
            let reference = evened(&lessons, n, m, wide);
            own = cells
                .iter()
                .zip(reference.chunks_exact(m))
                .map(|(seen, known)| near(seen, known))
                .collect();
        }
        Some(
            own.into_iter()
                .enumerate()
                .filter(|(cell, _)| !self.session.is_mark(*cell))
                .map(|(_, g)| g)
                .collect(),
        )
    }
}

fn near(seen: &[f32; 3], known: &[[f32; 3]]) -> usize {
    crate::glyph::nearest(seen, known.as_flattened())
}

/// The mean of every group, and how far its members stand from it on
/// average.
fn spread(
    cells: &[[f32; 3]],
    groups: &[usize],
    count: usize,
    skip: impl Fn(usize) -> bool,
) -> (Vec<[f32; 3]>, f32) {
    let each = || {
        cells
            .iter()
            .zip(groups)
            .enumerate()
            .filter(|(cell, _)| !skip(*cell))
            .map(|(_, v)| v)
    };
    let (mut sums, mut times) = (vec![[0f64; 3]; count], vec![0f64; count]);
    for (seen, &g) in each() {
        times[g] += 1.0;
        (0..3).for_each(|c| sums[g][c] += f64::from(seen[c]));
    }
    let means: Vec<[f32; 3]> = sums
        .iter()
        .zip(&times)
        .map(|(s, t)| s.map(|v| (v / t) as f32))
        .collect();
    let (mut off, mut all) = (0f64, 0f64);
    for (seen, &g) in each() {
        all += 1.0;
        off += (0..3)
            .map(|c| f64::from(seen[c] - means[g][c]).powi(2))
            .sum::<f64>();
    }
    (means, (off / all.max(1.0)) as f32)
}

/// What was learned of every colour at every cell, from the cells around it:
/// a cell nobody saw in a colour takes it from the ones that did.
fn evened(lessons: &[[f32; 4]], n: usize, m: usize, sigma: f64) -> Vec<[f32; 3]> {
    let bell = bell(sigma);
    let mut from = lessons.to_vec();
    for step in [1, n] {
        let mut to = vec![[0f32; 4]; from.len()];
        for cell in 0..n * n {
            let (line, at) = if step == 1 {
                (cell - cell % n, cell % n)
            } else {
                (cell % n, cell / n)
            };
            let low = at.saturating_sub(bell.len() - 1);
            for other in low..(at + bell.len()).min(n) {
                let w = bell[other.abs_diff(at)];
                let beside = (line + other * step) * m;
                for i in 0..m {
                    let (seen, sum) = (from[beside + i], &mut to[cell * m + i]);
                    (0..4).for_each(|c| sum[c] += seen[c] * w);
                }
            }
        }
        from = to;
    }
    from.iter()
        .map(|v| {
            if v[3] > 0.0 {
                [v[0] / v[3], v[1] / v[3], v[2] / v[3]]
            } else {
                // Nothing near was ever this colour: no cell is read as it.
                [f32::MAX / 1e20; 3]
            }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::channel::Channel;
    use crate::glyph::candidate;

    fn small(seed: u64) -> Session {
        Session {
            cell_px: 8,
            ..Session::new(seed)
        }
    }

    fn frames(session: &Session, seed: u64) -> Vec<Vec<u8>> {
        let mut noise = Noise::new(seed);
        let len = 700;
        (0..session.room() / len)
            .map(|_| (0..len).map(|_| (noise.next() >> 32) as u8).collect())
            .collect()
    }

    #[test]
    fn pilot_scenes_teach_each_cell_its_colours() {
        let session = small(7);
        // Over the pilots every cell shows every colour exactly twice.
        let m = usize::from(session.colours);
        let mut times = vec![0; session.cells().1 * m];
        for k in 0..session.pilots() {
            let groups = session.groups(k / m);
            for (cell, &g) in groups.iter().enumerate() {
                times[cell * m + session.shown(g, k)] += 1;
            }
        }
        assert!(times.iter().all(|&t| t == 2));
        // Another seed is another lesson.
        assert_ne!(session.pilot(0), small(8).pilot(0));

        let channel = Channel {
            vignette: 0.5,
            ..Channel::MIDDLE
        };
        let mut receiver = Receiver::new(session).unwrap();
        assert_eq!(
            receiver.see(&channel.shoot(&session.lock(), 1)),
            Ok(Seen::Lock)
        );
        // A pilot the camera missed is made up for by the others.
        for k in (0..session.pilots()).filter(|k| *k != 3) {
            let photo = channel.shoot(&session.pilot(k), k as u64);
            assert_eq!(receiver.see(&photo), Ok(Seen::Pilot(k)));
        }
        // What was learned of one colour differs from the middle to the
        // corner, by the light the corner loses.
        receiver.even_out();
        let n = session.across();
        let of = |cell: usize| receiver.reference[cell * m + 7][1];
        assert!(of(n * n / 2 + n / 2) > of(6 * n + 6) * 1.2);
        let sent = frames(&session, 1);
        let photo = channel.shoot(&session.data(&sent).unwrap(), 99);
        assert!(matches!(receiver.see(&photo), Ok(Seen::Frames(f, _)) if f == sent));
    }

    #[test]
    fn a_data_scene_uses_the_whole_area() {
        let session = Session::new(1);
        let (data, all) = session.cells();
        assert_eq!(all - data, 4 * 25, "four marks and nothing else");
        assert!(data * 1000 > all * 998);
        // The same cells in a picture that stands alone carry less.
        assert!(session.room() > candidate("P2-C").unwrap().room());
        let scene = session.data(&frames(&session, 2)).unwrap();
        assert!(finders(&scene).is_none(), "it carries no finder");
        // The order of a session: lock, lesson, data, and again.
        assert_eq!(session.scene(0), Scene::Lock);
        assert_eq!(session.scene(16), Scene::Pilot(15));
        assert_eq!(session.scene(17), Scene::Data(0));
        assert_eq!(session.scene(17 + 64), Scene::Lock);
        assert_eq!(session.scene(17 + 64 + 17), Scene::Data(64));
        assert_eq!(session.pictures(65), 65 + 34);
    }

    #[test]
    fn a_late_receiver_starts_from_clustering_and_converges() {
        let session = small(3);
        let channel = Channel::MIDDLE;
        let mut late = Receiver::new(session).unwrap();
        let mut repairs = Vec::new();
        for i in 0..6 {
            let sent = frames(&session, i);
            let photo = channel.shoot(&session.data(&sent).unwrap(), i);
            let Ok(Seen::Frames(read, repaired)) = late.see(&photo) else {
                panic!("scene {i} is not read");
            };
            assert_eq!(read, sent, "scene {i}");
            repairs.push(repaired);
        }
        // Every scene read is a lesson: the last ones need no more repair
        // than the first, which was read with no lesson at all.
        assert!(repairs[5] <= repairs[0], "{repairs:?}");
        // By then it reads as one that was there from the start.
        let mut early = Receiver::new(session).unwrap();
        early.see(&channel.shoot(&session.lock(), 0)).unwrap();
        for k in 0..session.pilots() {
            early
                .see(&channel.shoot(&session.pilot(k), k as u64))
                .unwrap();
        }
        let sent = frames(&session, 40);
        let photo = channel.shoot(&session.data(&sent).unwrap(), 41);
        let one = early.see(&photo).unwrap();
        assert!(matches!(&one, Seen::Frames(f, _) if *f == sent));
        assert!(matches!(late.see(&photo).unwrap(), Seen::Frames(f, _) if f == sent));
    }
}
