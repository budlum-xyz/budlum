//! A screen and a camera made up of numbers: what stands between a picture
//! and the photo of it, for tests and for the bench. It is a model; phones
//! decide.

use crate::code::Noise;
use crate::view::{sample, Plane};
use crate::{Picture, SIDE};

/// One screen, one camera and the hand that holds it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Channel {
    /// Camera pixels for one of the picture's.
    pub scale: f64,
    /// Blur of the lens, as camera pixels.
    pub blur: f64,
    /// Noise of the sensor, in steps of 255.
    pub noise: f32,
    /// Light the corners lose, from 0 to 1.
    pub vignette: f32,
    /// Light every channel takes from the two others.
    pub crosstalk: f32,
    /// How far one side of the picture is away: 0 for straight on.
    pub tilt: f64,
    /// How far the camera is turned, in radians.
    pub turn: f64,
    /// Colour at every second pixel only, as a video has it.
    pub halved: bool,
}

impl Channel {
    /// A close camera on a bright screen.
    ///
    /// Convenience: `tests/end_to_end/tests/receipt.rs` and
    /// `crates/bud-camera/src/measure.rs` photograph through it.
    pub const GOOD: Self = Self {
        scale: 1.9,
        blur: 0.7,
        noise: 2.0,
        vignette: 0.10,
        crosstalk: 0.05,
        tilt: 0.01,
        turn: 0.01,
        halved: true,
    };
    /// An arm's length.
    ///
    /// Convenience: `tests/end_to_end/tests/receipt.rs` photographs through
    /// it.
    pub const MIDDLE: Self = Self {
        scale: 1.5,
        blur: 1.0,
        noise: 4.0,
        vignette: 0.25,
        crosstalk: 0.10,
        tilt: 0.02,
        turn: 0.02,
        halved: true,
    };
    /// A dim room and an unsteady hand.
    const POOR: Self = Self {
        scale: 1.2,
        blur: 1.5,
        noise: 8.0,
        vignette: 0.40,
        crosstalk: 0.15,
        tilt: 0.03,
        turn: 0.03,
        halved: true,
    };

    /// The channels by name.
    pub const NAMED: [(&'static str, Self); 3] = [
        ("good", Self::GOOD),
        ("middle", Self::MIDDLE),
        ("poor", Self::POOR),
    ];

    /// The photo of `p`; `seed` moves the noise and the hand a little.
    #[must_use]
    pub fn shoot(&self, p: &Picture, seed: u64) -> Picture {
        let mut noise = Noise::new(seed);
        let far = SIDE as f64;
        let side = far * self.scale;
        // Room for a turned picture.
        let width = (side * (self.turn.sin().abs() + self.turn.cos().abs()) * 1.08) as usize;
        let middle = width as f64 / 2.0;
        let mut shake = || (f64::from(noise.unit()) - 0.5) * 2.0;
        let (dx, dy) = (shake(), shake());
        let (sin, cos) = self.turn.sin_cos();
        let to = [(-0.5, -0.5), (0.5, -0.5), (0.5, 0.5), (-0.5, 0.5)].map(|(x, y): (f64, f64)| {
            let near = 1.0 - self.tilt * (x + 0.5) * 2.0;
            let (x, y) = (x * side, y * side * near);
            (
                middle + dx + x * cos - y * sin,
                middle + dy + x * sin + y * cos,
            )
        });
        let from = [(0.0, 0.0), (far, 0.0), (far, far), (0.0, far)];
        let Some(back) = Plane::between(&to, &from) else {
            return p.clone();
        };
        let mut light = vec![[0f32; 3]; width * width];
        for (i, out) in light.iter_mut().enumerate() {
            let (x, y) = ((i % width) as f64 + 0.5, (i / width) as f64 + 0.5);
            let at = back.at(x, y);
            let inside = (0.0..far).contains(&at.0) && (0.0..far).contains(&at.1);
            // Around the picture, the dark frame of a screen.
            let c = if inside { sample(p, at) } else { [18.0; 3] };
            let off = ((x - middle).powi(2) + (y - middle).powi(2)) / (2.0 * middle * middle);
            let gain = 1.0 - self.vignette * off as f32;
            let all: f32 = c.iter().sum();
            *out = c.map(|v| {
                let mixed = v * (1.0 - self.crosstalk) + (all - v) / 2.0 * self.crosstalk;
                (mixed * 0.88 + 12.0) * gain
            });
        }
        soften(&mut light, width, self.blur);
        for v in light.iter_mut().flatten() {
            // Three throws are near enough to a bell.
            let throw: f32 = (0..3).map(|_| noise.unit()).sum::<f32>() - 1.5;
            *v += throw * 2.0 * self.noise;
        }
        if self.halved {
            halve_colour(&mut light, width);
        }
        Picture {
            width,
            height: width,
            rgb: light
                .iter()
                .map(|c| c.map(|v| v.round().clamp(0.0, 255.0) as u8))
                .collect(),
        }
    }
}

/// The weights of a bell `sigma` wide, from its middle out.
pub(crate) fn bell(sigma: f64) -> Vec<f32> {
    let reach = (sigma * 2.5).ceil() as i32;
    let all: Vec<f64> = (0..=reach)
        .map(|i| (-f64::from(i * i) / (2.0 * sigma * sigma)).exp())
        .collect();
    let sum = all[0] + 2.0 * all[1..].iter().sum::<f64>();
    all.iter().map(|v| (v / sum) as f32).collect()
}

/// Blur a square of `width` colours; past the edge the edge goes on.
fn soften(light: &mut Vec<[f32; 3]>, width: usize, sigma: f64) {
    if sigma <= 0.0 {
        return;
    }
    let bell = bell(sigma);
    for step in [1, width] {
        let old = std::mem::take(light);
        *light = (0..old.len())
            .map(|i| {
                let (line, at) = if step == 1 {
                    (i - i % width, i % width)
                } else {
                    (i % width, i / width)
                };
                let mut out = old[i].map(|v| v * bell[0]);
                for (k, w) in bell.iter().enumerate().skip(1) {
                    let a = old[line + at.saturating_sub(k) * step];
                    let b = old[line + (at + k).min(width - 1) * step];
                    for c in 0..3 {
                        out[c] += (a[c] + b[c]) * w;
                    }
                }
                out
            })
            .collect();
    }
}

/// Keep brightness, and one colour for every two by two pixels.
fn halve_colour(light: &mut [[f32; 3]], width: usize) {
    let bright = |c: &[f32; 3]| c[0] * 0.299 + c[1] * 0.587 + c[2] * 0.114;
    for y in (0..width - 1).step_by(2) {
        for x in (0..width - 1).step_by(2) {
            let four = [0, 1, width, width + 1].map(|d| y * width + x + d);
            let mut mean = [0f32; 3];
            for i in four {
                let own = bright(&light[i]);
                for c in 0..3 {
                    mean[c] += (light[i][c] - own) / 4.0;
                }
            }
            for i in four {
                let own = bright(&light[i]);
                light[i] = mean.map(|m| own + m);
            }
        }
    }
}
