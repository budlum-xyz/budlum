//! Finding the plane a content's bytes lie on.
//!
//! Only the writer does this. The header of a known format names the plane;
//! for everything else the machine tries a few on a sample and keeps the one
//! that costs least. A wrong choice costs bytes and nothing else.

use crate::machine::{write, Blind, Geometry, Haste, Number, Setup};
use crate::video::DEEP;

/// What the machine is told about a content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plane {
    /// The plane.
    pub geometry: Geometry,
}

impl Plane {
    /// The plane for reading beside a reference. Numbers are read by
    /// arithmetic on their neighbours, which no reference joins; a copy
    /// needs its bytes compared, so they become records.
    #[must_use]
    pub fn beside(self) -> Self {
        let n = match self.geometry {
            Geometry::Number(n) => n,
            Geometry::Index { .. } | Geometry::Ink { .. } => {
                let geometry = Geometry::Record { step: 1, band: 0 };
                return Self { geometry };
            }
            _ => return self,
        };
        let pixel = u32::from(n.width) * u32::from(n.channels);
        let step = if n.row > 0 { n.row.min(65_535) } else { pixel };
        Self {
            geometry: Geometry::Record { step, band: pixel },
        }
    }
}

const TEXT: Plane = Plane {
    geometry: Geometry::Text,
};

const fn table(sep: u8) -> Plane {
    Plane {
        geometry: Geometry::Table { sep },
    }
}

fn le(b: &[u8], at: usize, n: usize) -> Option<u32> {
    let bytes = b.get(at..at + n)?;
    Some(bytes.iter().rev().fold(0, |v, &x| (v << 8) | u32::from(x)))
}

/// PCM samples of a WAV file.
fn wave(b: &[u8]) -> Option<Geometry> {
    if !b.starts_with(b"RIFF") || b.get(8..12)? != b"WAVE" {
        return None;
    }
    let mut at = 12;
    let mut shape = None;
    while at + 8 <= b.len() && at < 1 << 16 {
        let (id, size) = (b.get(at..at + 4)?, le(b, at + 4, 4)? as usize);
        if id == b"fmt " {
            let kind = le(b, at + 8, 2)?;
            let pcm = kind == 1 || (kind == 0xFFFE && le(b, at + 32, 2) == Some(1));
            shape = pcm.then_some((le(b, at + 10, 2)?, le(b, at + 22, 2)? / 8));
        }
        if id == b"data" {
            let (channels, width) = shape?;
            return ((1..=4).contains(&channels) && (1..=4).contains(&width)).then_some(
                Geometry::Number(Number {
                    row: 0,
                    width: width as u8,
                    channels: channels as u8,
                    swap: width > 1,
                    signed: width > 1,
                    offset: (at + 8) as u32,
                    phase: 0,
                }),
            );
        }
        at += 8 + size + (size & 1);
    }
    None
}

/// Pixels of a BMP, PPM or PGM file.
fn pixels(b: &[u8]) -> Option<Geometry> {
    let number = |row: u32, channels: u32, offset: u32| {
        let g = Geometry::Number(Number {
            row,
            width: 1,
            channels: channels as u8,
            swap: false,
            signed: false,
            offset,
            phase: 0,
        });
        g.check().is_ok().then_some(g)
    };
    if b.starts_with(b"BM") {
        let (offset, width) = (le(b, 10, 4)?, le(b, 18, 4)?);
        let (depth, packed) = (le(b, 28, 2)?, le(b, 30, 4)?);
        if packed != 0 && packed != 3 || !matches!(depth, 8 | 24 | 32) || width > 65_536 {
            return None;
        }
        let row = (width * depth / 8).div_ceil(4) * 4;
        return number(row, depth / 8, offset).or(Some(Geometry::Record {
            step: row.min(65_535),
            band: depth / 8,
        }));
    }
    let channels = match b.get(..2)? {
        b"P5" => 1,
        b"P6" => 3,
        _ => return None,
    };
    let mut at = 2;
    let mut read = || {
        loop {
            match b.get(at)? {
                b'#' => {
                    while *b.get(at)? != b'\n' {
                        at += 1;
                    }
                }
                b' ' | b'\t' | b'\r' | b'\n' => at += 1,
                _ => break,
            }
        }
        let mut v = 0u32;
        while let Some(d) = b.get(at).filter(|d| d.is_ascii_digit()) {
            v = v.checked_mul(10)?.checked_add(u32::from(d - b'0'))?;
            at += 1;
        }
        Some((v, at))
    };
    let (width, _) = read()?;
    let _ = read()?;
    let (most, end) = read()?;
    if most > 255 {
        return None;
    }
    number(width.checked_mul(channels)?, channels, end as u32 + 1)
}

/// Whether the file is x86 machine code: ELF or PE for that processor.
fn is_x86(b: &[u8]) -> bool {
    if b.starts_with(b"\x7FELF") {
        return matches!(le(b, 18, 2), Some(0x3E | 3));
    }
    if b.starts_with(b"MZ") {
        let at = le(b, 60, 4).unwrap_or(0) as usize;
        return b.get(at..at + 4) == Some(b"PE\0\0")
            && matches!(le(b, at + 4, 2), Some(0x8664 | 0x14C));
    }
    false
}

fn is_text(sample: &[u8]) -> bool {
    let odd = sample
        .iter()
        .filter(|&&b| b < 9 || (14..32).contains(&b) || b == 127)
        .count();
    odd * 200 <= sample.len()
}

/// 64 KiB a third of the way in, where the head of a file is behind.
fn sample_of(content: &[u8]) -> &[u8] {
    let from = (content.len() / 3).min(content.len().saturating_sub(65_536));
    &content[from..content.len().min(from + 65_536)]
}

/// Whether a content is mostly text.
pub(crate) fn is_text_in(content: &[u8]) -> bool {
    is_text(sample_of(content))
}

/// Record lengths at which the sample repeats itself best.
fn steps(sample: &[u8]) -> Vec<u32> {
    let mut scored: Vec<(u32, u32)> = (1..=512usize)
        .filter(|&s| s * 8 < sample.len())
        .map(|s| {
            let same = sample
                .iter()
                .zip(&sample[s..])
                .filter(|(a, b)| a == b)
                .count();
            let near = sample
                .iter()
                .zip(&sample[s..])
                .filter(|(&a, &b)| a.abs_diff(b) < 4)
                .count();
            let of = sample.len() - s;
            (((2 * same + near) * 1000 / of) as u32, s as u32)
        })
        .collect();
    scored.sort_by_key(|&(score, s)| (std::cmp::Reverse(score), s));
    let mut out: Vec<u32> = Vec::new();
    for (_, s) in scored.into_iter().take(12) {
        if !out.iter().any(|&o| s % o == 0 && o > 1) && out.len() < 3 {
            out.push(s);
        }
    }
    out
}

/// The planes worth trying, the likeliest first. One plane: the header
/// settles it.
#[must_use]
pub fn candidates(content: &[u8]) -> Vec<Plane> {
    if let Some(geometry) = wave(content).or_else(|| pixels(content)) {
        return vec![Plane { geometry }];
    }
    if is_x86(content) {
        return vec![Plane {
            geometry: Geometry::Code,
        }];
    }
    let sample = sample_of(content);
    if is_text(sample) {
        let mut out = vec![TEXT];
        let lines: Vec<&[u8]> = sample.split(|&b| b == b'\n').take(400).collect();
        let mut best = (0usize, 0u8);
        for &sep in b",\t;|" {
            let n = lines
                .iter()
                .filter(|l| l.iter().filter(|&&b| b == sep).count() >= 2)
                .count();
            if n > best.0 {
                best = (n, sep);
            }
        }
        if best.0 * 5 > lines.len() || (best.0 > 0 && lines.len() < 5) {
            out.push(table(best.1));
        }
        out.extend([table(0), table(b' ')]);
        return out;
    }
    let mut out = vec![table(0), TEXT];
    for step in steps(sample) {
        let band = [4, 2].into_iter().find(|b| step % b == 0).unwrap_or(0);
        out.push(Plane {
            geometry: Geometry::Record { step, band },
        });
    }
    out
}

/// A gain smaller than this many hundredths is none: the content goes
/// straight, without entering the machine.
pub const NOTABLE: usize = 3;

/// The plane that writes samples of `content` smallest and the hundredths it
/// shortens them by, or none when that is not notable.
#[must_use]
pub fn find(content: &[u8]) -> Option<(Plane, usize)> {
    let taken = (content.len() / 16)
        .clamp(4_096, 16_384)
        .min(content.len().div_ceil(2));
    let last = content.len() - taken;
    let cost_with = |p: &Plane, from: usize, haste: Haste| {
        let sample = content.get(from..from + taken).unwrap_or_default();
        let setup = Setup {
            geometry: p.geometry.from(from as u64),
            haste,
            near: &[],
            turns: &[],
        };
        write(sample, &[sample.len()], setup, &mut Blind).map_or(taken, |w| w.bytes.len())
    };
    let cost = |p: &Plane, from: usize| cost_with(p, from, Haste::None);
    let all = candidates(content);
    let costs: Vec<usize> = all.iter().map(|p| cost(p, last / 2)).collect();
    let (mut best, mut middle) = all.iter().zip(costs.iter().copied()).min_by_key(|c| c.1)?;
    // The deep reader does not need records to be told: where it may read,
    // it is asked too.
    if matches!(best.geometry, Geometry::Record { .. }) && content.len() <= DEEP {
        let read = |p: &&Plane| matches!(p.geometry, Geometry::Text | Geometry::Table { .. });
        let text = all.iter().zip(&costs).filter(|c| read(&c.0));
        if let Some((text, _)) = text.min_by_key(|c| c.1) {
            let deep = cost_with(text, last / 2, Haste::Deep);
            if deep < middle {
                (best, middle) = (text, deep);
            }
        }
    }
    let gain = |cost: usize, of: usize| 100 * of.saturating_sub(cost) / of.max(1);
    if gain(middle, taken) >= 3 * NOTABLE {
        return Some((*best, gain(middle, taken)));
    }
    // The middle may be a picture inside a document: ask four more places
    // before giving up.
    let others = [0, last / 4, last - last / 4, last].map(|from| cost(best, from));
    let gain = gain(middle + others.iter().sum::<usize>(), 5 * taken);
    (gain >= NOTABLE).then_some((*best, gain))
}
