//! P2: pictures of glyphs that stand alone.
//!
//! A glyph is a shape in a colour. A picture has an anchor in every corner, a
//! strip along its top that shows every glyph again and again, and glyphs
//! that spell bytes everywhere else. The reader learns from the strip what
//! each glyph looks like through this screen and this camera.

use crate::code::{Code, Spelling};
use crate::view::{corners, draw_finder, finders, sample, Plane, Quad, FINDER_AT, FINDER_ROOM};
use crate::{CameraError, Picture, SIDE};

/// The numbers of one kind of glyph picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GlyphProfile {
    /// Pixels of a glyph's side.
    pub tile_px: u8,
    /// Bits its shape says: 0, 2 (stripes) or 4.
    pub shape_bits: u8,
    /// How many colours it comes in: 4, 8, 27 or 64.
    pub colours: u8,
    /// Check bytes in every 255.
    pub ecc: u8,
}

/// The candidates that are measured, by name.
pub const CANDIDATES: [(&str, GlyphProfile); 7] = [
    ("P2-A", profile(8, 4, 4)),
    ("P2-B", profile(6, 2, 8)),
    ("P2-C", profile(4, 0, 8)),
    ("P2-D", profile(3, 0, 8)),
    ("P2-E27", profile(4, 0, 27)),
    ("P2-E64", profile(4, 0, 64)),
    ("P2-F", profile(2, 4, 4)),
];

const fn profile(tile_px: u8, shape_bits: u8, colours: u8) -> GlyphProfile {
    GlyphProfile {
        tile_px,
        shape_bits,
        colours,
        ecc: 32,
    }
}

/// The candidate called `name`, in any case.
#[must_use]
pub fn candidate(name: &str) -> Option<GlyphProfile> {
    CANDIDATES
        .iter()
        .find(|c| c.0.eq_ignore_ascii_case(name))
        .map(|c| c.1)
}

/// What a cell of the grid is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cell {
    Anchor,
    /// The strip, at this place of it.
    Strip(usize),
    Data,
}

impl GlyphProfile {
    /// Bits a whole picture of these glyphs would carry, in bytes, before
    /// anchors, strip and checks.
    #[must_use]
    pub fn raw_bytes(&self) -> usize {
        self.spelling().map_or(0, |s| s.bytes(self.across().pow(2)))
    }

    /// Bytes of frames one picture carries.
    #[must_use]
    pub fn room(&self) -> usize {
        self.code().map_or(0, |c| c.room())
    }

    fn across(&self) -> usize {
        SIDE / usize::from(self.tile_px.max(1))
    }

    fn side(&self) -> usize {
        self.across() * usize::from(self.tile_px)
    }

    fn radix(&self) -> usize {
        usize::from(self.colours) << self.shape_bits
    }

    fn spelling(&self) -> Option<Spelling> {
        let shapes = matches!(self.shape_bits, 0 | 2 | 4);
        let colours = matches!(self.colours, 4 | 8 | 27 | 64);
        if !shapes || !colours || !(2..=32).contains(&self.tile_px) {
            return None;
        }
        Spelling::new(self.radix())
    }

    fn code(&self) -> Option<Code> {
        let glyphs = self.places().iter().filter(|c| **c == Cell::Data).count();
        Code::new(self.spelling()?.bytes(glyphs), usize::from(self.ecc))
    }

    /// Every cell of the grid, row by row.
    fn places(&self) -> Vec<Cell> {
        let n = self.across();
        let corner = FINDER_ROOM.div_ceil(usize::from(self.tile_px.max(1)));
        let wide = n.saturating_sub(2 * corner);
        let mut out = Vec::with_capacity(n * n);
        for y in 0..n {
            for x in 0..n {
                let beside = x < corner || x >= n - corner.min(n);
                out.push(if (y < corner || y >= n - corner.min(n)) && beside {
                    Cell::Anchor
                } else if y < corner {
                    Cell::Strip(y * wide + x - corner)
                } else {
                    Cell::Data
                });
            }
        }
        out
    }

    /// The colour of pixel `(x, y)` of `glyph`.
    fn pixel(&self, glyph: usize, x: usize, y: usize) -> [u8; 3] {
        let (shape, colour) = (
            glyph / usize::from(self.colours),
            glyph % usize::from(self.colours),
        );
        let t = usize::from(self.tile_px);
        let rgb = palette(self.colours, colour);
        let lit = match self.shape_bits {
            0 => return rgb,
            // Stripes across, down, and along both diagonals.
            2 => {
                let place = match shape {
                    0 => y,
                    1 => x,
                    2 => x + y,
                    _ => x + t - y % t,
                };
                2 * (place % t) < t
            }
            // Two cells a side, each lit or not on its own: a camera keeps
            // brightness at every pixel and colour at every second one.
            _ if t < 4 => shape >> (2 * y / t * 2 + 2 * x / t) & 1 == 1,
            // The sixteen Walsh patterns: any two differ in half their area.
            _ => {
                let (cx, cy) = (4 * x / t, 4 * y / t);
                let odd = ((shape & 3) & cx).count_ones() + ((shape >> 2) & cy).count_ones();
                odd % 2 == 0
            }
        };
        match (lit, t < 4) {
            (true, _) => rgb,
            (false, true) => rgb.map(|v| (u16::from(v) * 2 / 5) as u8),
            // Black stripes on black are no stripes.
            (false, false) if rgb == [0; 3] => [255; 3],
            (false, false) => [0; 3],
        }
    }

    /// Points a side at which a glyph is looked at.
    fn looks(&self) -> usize {
        match (self.shape_bits, self.tile_px) {
            (0, 0..=3) => 1,
            (0, _) => 2,
            (_, 0..=3) => 2,
            (2, _) => 3,
            _ => 4,
        }
    }
}

/// Colour `i` of `colours`.
pub(crate) fn palette(colours: u8, i: usize) -> [u8; 3] {
    let steps = |n: usize| {
        let level = |v: usize| (v % n * 255 / (n - 1)) as u8;
        [level(i), level(i / n), level(i / n / n)]
    };
    match colours {
        2 => [if i == 0 { 0 } else { 255 }; 3],
        // As far apart as two channels of colour allow.
        4 => [[255, 80, 80], [80, 255, 80], [90, 110, 255], [255, 230, 60]][i % 4],
        27 => steps(3),
        64 => steps(4),
        _ => steps(2),
    }
}

/// Draw `frames`, all of one length, into one picture.
///
/// # Errors
///
/// [`CameraError::Profile`] and [`CameraError::TooMuch`].
pub fn draw(profile: &GlyphProfile, frames: &[Vec<u8>]) -> Result<Picture, CameraError> {
    let code = profile.code().ok_or(CameraError::Profile)?;
    let spelling = profile.spelling().ok_or(CameraError::Profile)?;
    let bytes = code.write(frames).ok_or(CameraError::TooMuch)?;
    let places = profile.places();
    let data = places.iter().filter(|c| **c == Cell::Data).count();
    let mut glyphs = spelling.write(&bytes, data).into_iter();
    let (t, n) = (usize::from(profile.tile_px), profile.across());
    let mut p = Picture::plain(SIDE, SIDE, [255; 3]);
    for (i, cell) in places.iter().enumerate() {
        let glyph = match cell {
            Cell::Anchor => continue,
            Cell::Strip(k) => k % profile.radix(),
            Cell::Data => glyphs.next().unwrap_or(0),
        };
        let (x0, y0) = (i % n * t, i / n * t);
        for y in 0..t {
            for x in 0..t {
                p.rgb[(y0 + y) * SIDE + x0 + x] = profile.pixel(glyph, x, y);
            }
        }
    }
    let far = profile.side() - FINDER_ROOM;
    for (x, y) in [(0, 0), (far, 0), (far, far), (0, far)] {
        draw_finder(&mut p, x, y);
    }
    Ok(p)
}

/// What a picture was read as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The frames, as they were drawn.
    pub frames: Vec<Vec<u8>>,
    /// Bytes that were misread and repaired.
    pub repaired: usize,
}

/// Read the picture in the photo `p`, at any angle and in any quarter turn.
///
/// # Errors
///
/// [`CameraError`] for a photo that shows no such picture or too poor a one.
pub fn read(profile: &GlyphProfile, p: &Picture) -> Result<Read, CameraError> {
    if !p.is_sound() {
        return Err(CameraError::Picture);
    }
    let code = profile.code().ok_or(CameraError::Profile)?;
    let spelling = profile.spelling().ok_or(CameraError::Profile)?;
    let mut seen = finders(p).ok_or(CameraError::NoCorners)?;
    for _ in 0..4 {
        if let Some(read) = read_at(profile, p, &seen, code, spelling) {
            return Ok(read);
        }
        seen.rotate_left(1);
    }
    Err(CameraError::Unreadable)
}

fn read_at(
    profile: &GlyphProfile,
    p: &Picture,
    seen: &Quad,
    code: Code,
    spelling: Spelling,
) -> Option<Read> {
    let plane = Plane::between(&corners(profile.side(), FINDER_AT), seen)?;
    let (n, looks) = (profile.across(), profile.looks());
    let t = f64::from(profile.tile_px);
    let points = looks * looks;
    let look = |i: usize, out: &mut Vec<f32>| {
        out.clear();
        let (x0, y0) = ((i % n) as f64 * t, (i / n) as f64 * t);
        for y in 0..looks {
            for x in 0..looks {
                let within = |k: usize| (k as f64 + 0.5) * t / looks as f64;
                out.extend(sample(p, plane.at(x0 + within(x), y0 + within(y))));
            }
        }
    };
    // What each glyph of the strip looks like here.
    let radix = profile.radix();
    let places = profile.places();
    let mut taught = vec![0f32; radix * points * 3];
    let mut times = vec![0f32; radix];
    let mut own = Vec::with_capacity(points * 3);
    for (i, cell) in places.iter().enumerate() {
        if let Cell::Strip(k) = cell {
            look(i, &mut own);
            let glyph = k % radix;
            times[glyph] += 1.0;
            for (sum, v) in taught[glyph * points * 3..].iter_mut().zip(&own) {
                *sum += v;
            }
        }
    }
    for (glyph, sums) in taught.chunks_exact_mut(points * 3).enumerate() {
        if times[glyph] == 0.0 {
            return None;
        }
        sums.iter_mut().for_each(|v| *v /= times[glyph]);
    }
    let mut glyphs = Vec::with_capacity(places.len());
    for (i, cell) in places.iter().enumerate() {
        if *cell == Cell::Data {
            look(i, &mut own);
            glyphs.push(nearest(&own, &taught));
        }
    }
    let (frames, repaired, _) = code.read(&spelling.read(&glyphs))?;
    Some(Read { frames, repaired })
}

/// Which of the rows of `known` is nearest to `own`.
pub(crate) fn nearest(own: &[f32], known: &[f32]) -> usize {
    let far = |row: &[f32]| -> f32 { row.iter().zip(own).map(|(a, b)| (a - b) * (a - b)).sum() };
    let mut best = (0, f32::MAX);
    for (i, row) in known.chunks_exact(own.len()).enumerate() {
        let d = far(row);
        if d < best.1 {
            best = (i, d);
        }
    }
    best.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::Channel;
    use crate::code::Noise;

    fn frames(profile: &GlyphProfile, len: usize) -> Vec<Vec<u8>> {
        let mut noise = Noise::new(11);
        (0..profile.room() / len)
            .map(|_| (0..len).map(|_| (noise.next() >> 32) as u8).collect())
            .collect()
    }

    #[test]
    fn a_glyph_picture_round_trips_through_its_own_reader() {
        // The capacities the candidates were chosen by.
        let raw = [12_288, 18_062, 24_576, 43_605, 38_912, 49_152, 196_608];
        for ((name, profile), raw) in CANDIDATES.iter().zip(raw) {
            assert_eq!(profile.raw_bytes(), raw, "{name}");
            let sent = frames(profile, 2_937);
            assert!(!sent.is_empty(), "{name} carries a frame of the network");
            let picture = draw(profile, &sent).unwrap();
            let read = read(profile, &picture).unwrap();
            assert_eq!(read.frames, sent, "{name}");
            assert_eq!(read.repaired, 0, "{name}");
        }
        let (_, a) = CANDIDATES[0];
        assert_eq!(draw(&a, &frames(&a, 700)[..1]).map(|_| ()), Ok(()));
        assert_eq!(
            draw(&a, &vec![vec![0; 2_937]; 9]).err(),
            Some(CameraError::TooMuch)
        );
        let odd = GlyphProfile { colours: 5, ..a };
        assert_eq!(draw(&odd, &[]).err(), Some(CameraError::Profile));
    }

    #[test]
    fn a_blurred_and_tilted_glyph_picture_still_reads() {
        for name in ["P2-A", "P2-B", "P2-C"] {
            let profile = candidate(name).unwrap();
            let sent = frames(&profile, 2_937);
            let picture = draw(&profile, &sent).unwrap();
            let photo = Channel {
                tilt: 0.05,
                turn: 0.08,
                ..Channel::GOOD
            }
            .shoot(&picture, 1);
            assert_ne!(photo.width, picture.width);
            assert_eq!(read(&profile, &photo).unwrap().frames, sent, "{name}");
        }
        // On its side as well, as a phone is held.
        let profile = candidate("P2-C").unwrap();
        let sent = frames(&profile, 2_937);
        let photo = Channel {
            turn: std::f64::consts::FRAC_PI_2,
            ..Channel::GOOD
        }
        .shoot(&draw(&profile, &sent).unwrap(), 2);
        assert_eq!(read(&profile, &photo).unwrap().frames, sent);
        // A photo of nothing says so.
        let blank = Picture::plain(900, 700, [200, 180, 160]);
        assert_eq!(read(&profile, &blank).err(), Some(CameraError::NoCorners));
    }
}
