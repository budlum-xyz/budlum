//! From a screen to a camera.
//!
//! Two ways to show the wire frames of an object to a camera, and the bench
//! that measures them side by side:
//!
//! - [`glyph`]: pictures that stand alone. Four corner anchors, a strip that
//!   shows every glyph, then a grid of glyphs, each a shape in a colour.
//! - [`session`]: the reference scene mode. Pilot scenes teach the receiver
//!   how every cell shows every colour at its own place; the data scenes
//!   after them use the whole area.
//!
//! What a picture carries is bytes: `B.U.D.` frames, each with one RaptorQ
//! symbol, so a picture that is lost costs repair symbols and nothing else.
//! The camera path stays closed until phones have been measured; [`channel`]
//! and [`measure`] are the simulation it is prepared with, and no rate of
//! theirs is a claim about a camera.

pub mod channel;
mod code;
pub mod glyph;
pub mod measure;
pub mod session;
mod view;

/// The side of every picture drawn here, in pixels.
pub const SIDE: usize = 1024;

/// The longest side of a picture read here: a phone's photo.
pub const MAX_SIDE: usize = 8192;

/// A picture: rows of red, green and blue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Pixels across.
    pub width: usize,
    /// Pixels down.
    pub height: usize,
    /// The pixels, row by row.
    pub rgb: Vec<[u8; 3]>,
}

impl Picture {
    /// A picture of one colour.
    #[must_use]
    pub fn plain(width: usize, height: usize, colour: [u8; 3]) -> Self {
        Self {
            width,
            height,
            rgb: vec![colour; width * height],
        }
    }

    /// Whether the pixels are as many as the sides say, and no more than a
    /// reader takes.
    #[must_use]
    pub fn is_sound(&self) -> bool {
        (1..=MAX_SIDE).contains(&self.width)
            && (1..=MAX_SIDE).contains(&self.height)
            && self.rgb.len() == self.width * self.height
    }

    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, colour: [u8; 3]) {
        for row in self.rgb.chunks_exact_mut(self.width).skip(y).take(h) {
            row.iter_mut().skip(x).take(w).for_each(|p| *p = colour);
        }
    }
}

/// Why nothing was drawn or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraError {
    /// The profile's numbers name no picture.
    Profile,
    /// More bytes than one picture carries, or frames of different lengths.
    TooMuch,
    /// The picture's sides and pixels do not fit.
    Picture,
    /// The corners of a picture are not to be seen.
    NoCorners,
    /// More glyphs were misread than the checks repair.
    Unreadable,
}

impl std::fmt::Display for CameraError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Profile => "no picture has these numbers",
            Self::TooMuch => "more frames than one picture carries",
            Self::Picture => "a picture of other sides than its pixels",
            Self::NoCorners => "the picture's corners are not to be seen",
            Self::Unreadable => "too much of the picture was misread",
        })
    }
}

impl std::error::Error for CameraError {}
