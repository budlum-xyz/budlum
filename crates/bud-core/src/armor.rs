//! Text armors: any stored bytes as text, one line a scene.
//!
//! A message box counts characters its own way, so there are three
//! alphabets and one rule. The first line names the armor, every line but
//! the last two carries exactly one scene of 2 911 bytes, and the last line
//! holds the text to its bytes:
//!
//! ```text
//! BUD-ARMOR 1 z85
//! <2 911 bytes>
//! ...
//! end commitment=<hex>
//! ```
//!
//! - `b94`: every printable ASCII character but the space; 9 bytes in 11
//!   characters. The shortest where bytes of UTF-8 are counted. A QR video
//!   of one scene is a single line, `BQV3:` and the rest of it: the video
//!   holds the check of its own content.
//! - `z85`: Z85's alphabet, which quotes well in source text; 4 bytes in 5.
//! - `b32768`: one character of the basic plane for 15 bits; the shortest
//!   where UTF-16 units or characters are counted.
//!
//! One object has one text in each: any other spelling is refused.
//! `crates/bud-qrv/src/text.rs` writes the same B94.

use crate::film::MAGIC;
use sha2::{Digest, Sha256};
use std::io::{BufRead, Read, Write};

/// Bytes one line carries: what a version 40 symbol of level L holds beside
/// its frame header.
pub const SCENE_BYTES: usize = 2_911;
/// What the text of a QR video of one scene starts with.
const SHORT: &str = "BQV3:";

const HEAD: &str = "BUD-ARMOR 1 ";
const FOOT: &str = "end commitment=";
/// The longest line in bytes: 1 553 characters of three bytes.
const LONGEST_LINE: u64 = 4_700;
const Z85: &[u8; 85] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

/// An alphabet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Armor {
    /// 94 printable ASCII characters.
    B94,
    /// Z85's alphabet.
    Z85,
    /// 32 768 characters of the basic plane.
    B32768,
}

/// Why a text was refused.
///
/// Convenience: the refusal of `Armor`, which
/// `src/bin/support/storage_text.rs` drives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArmorError {
    /// The first or the last line is not one of an armor.
    #[error("not an armored text")]
    Frame,
    /// A line, counted from 1, holds what no scene writes.
    #[error("line {0} is damaged")]
    Line(u64),
    /// The text is not the bytes it names.
    #[error("the text is not the one that was written")]
    Commitment,
    /// Reading or writing failed.
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for ArmorError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Digits that carry `len` bytes in base `base`, the fewest there are.
const fn digits_for(len: usize, base: u128) -> usize {
    let mut digits = 0;
    let mut reach = 1u128;
    while reach < 1 << (8 * len) {
        reach *= base;
        digits += 1;
    }
    digits
}

/// A code of blocks: `bytes` bytes as the digits of one number.
struct Blocks {
    bytes: usize,
    base: u128,
}

impl Blocks {
    fn put(&self, scene: &[u8], out: &mut String, digit: impl Fn(u8) -> char) {
        for block in scene.chunks(self.bytes) {
            let mut v = block.iter().fold(0u128, |v, b| (v << 8) | u128::from(*b));
            let mut digits = vec![0u8; digits_for(block.len(), self.base)];
            for d in digits.iter_mut().rev() {
                *d = u8::try_from(v % self.base).unwrap_or(0);
                v /= self.base;
            }
            out.extend(digits.into_iter().map(&digit));
        }
    }

    fn take(&self, line: &str, value: impl Fn(u8) -> Option<u8>) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(SCENE_BYTES);
        for part in line.as_bytes().chunks(digits_for(self.bytes, self.base)) {
            let len = (1..=self.bytes).find(|n| digits_for(*n, self.base) == part.len())?;
            let mut v = 0u128;
            for c in part {
                v = v * self.base + u128::from(value(*c)?);
            }
            if v >> (8 * len) != 0 {
                return None;
            }
            out.extend_from_slice(v.to_be_bytes().get(16 - len..)?);
        }
        Some(out)
    }
}

const NINES: Blocks = Blocks { bytes: 9, base: 94 };
const FOURS: Blocks = Blocks { bytes: 4, base: 85 };

/// The characters of 15 bits in order, as first and last of each run, and
/// those of the seven bits a tail of at most seven takes. The table is that
/// of the `base32768` package by qntm (MIT license), so its readers read a
/// line: every character is one UTF-16 unit and no normalization changes it.
const WIDE: [(u16, u16); 52] = [
    (0x04A0, 0x04BF),
    (0x0500, 0x051F),
    (0x0680, 0x06BF),
    (0x0760, 0x079F),
    (0x07C0, 0x07DF),
    (0x1000, 0x101F),
    (0x10A0, 0x10BF),
    (0x1100, 0x115F),
    (0x1180, 0x119F),
    (0x11E0, 0x123F),
    (0x1260, 0x127F),
    (0x12E0, 0x12FF),
    (0x1320, 0x133F),
    (0x13A0, 0x13DF),
    (0x1420, 0x165F),
    (0x16A0, 0x16DF),
    (0x1780, 0x179F),
    (0x1820, 0x185F),
    (0x18C0, 0x18DF),
    (0x1980, 0x199F),
    (0x19E0, 0x19FF),
    (0x1A20, 0x1A3F),
    (0x1BC0, 0x1BDF),
    (0x1C00, 0x1C1F),
    (0x1D00, 0x1D1F),
    (0x21E0, 0x21FF),
    (0x22C0, 0x22DF),
    (0x2340, 0x23DF),
    (0x2400, 0x241F),
    (0x2500, 0x275F),
    (0x2780, 0x27BF),
    (0x2800, 0x297F),
    (0x29A0, 0x29BF),
    (0x2A20, 0x2A5F),
    (0x2A80, 0x2ABF),
    (0x2AE0, 0x2B5F),
    (0x2C00, 0x2C1F),
    (0x2C80, 0x2CDF),
    (0x2D00, 0x2D1F),
    (0x2D40, 0x2D5F),
    (0x2EA0, 0x2EDF),
    (0x31C0, 0x31DF),
    (0x3400, 0x4D9F),
    (0x4DC0, 0x9FBF),
    (0xA000, 0xA47F),
    (0xA4A0, 0xA4BF),
    (0xA500, 0xA5FF),
    (0xA640, 0xA65F),
    (0xA6A0, 0xA6DF),
    (0xA700, 0xA75F),
    (0xA780, 0xA79F),
    (0xA840, 0xA85F),
];
const NARROW: [(u16, u16); 2] = [(0x0180, 0x019F), (0x0240, 0x029F)];

/// The character number `v` of `runs`.
fn nth(runs: &[(u16, u16)], mut v: u16) -> char {
    for &(first, last) in runs {
        let n = last - first + 1;
        if v < n {
            return char::from_u32(u32::from(first + v)).unwrap_or('?');
        }
        v -= n;
    }
    '?'
}

/// The number of `c` in `runs`.
fn place(runs: &[(u16, u16)], c: u16) -> Option<u16> {
    let mut before = 0;
    for &(first, last) in runs {
        if (first..=last).contains(&c) {
            return Some(before + (c - first));
        }
        before += last - first + 1;
    }
    None
}

fn wide(v: u16) -> char {
    nth(&WIDE, v)
}

fn narrow(v: u16) -> char {
    nth(&NARROW, v)
}

/// The value of a character and how many bits it has.
fn bits_of(c: char) -> Option<(u16, u32)> {
    let c = u16::try_from(u32::from(c)).ok()?;
    place(&WIDE, c)
        .map(|v| (v, 15))
        .or_else(|| place(&NARROW, c).map(|v| (v, 7)))
}

fn put_wide(scene: &[u8], out: &mut String) {
    let (mut held, mut bits) = (0u32, 0u32);
    for b in scene {
        held = (held << 8) | u32::from(*b);
        bits += 8;
        if bits >= 15 {
            bits -= 15;
            out.push(wide(u16::try_from((held >> bits) & 0x7FFF).unwrap_or(0)));
        }
        held &= (1 << bits) - 1;
    }
    // What the last character has over is ones.
    let tail =
        |to: u32| u16::try_from((held << (to - bits)) | ((1 << (to - bits)) - 1)).unwrap_or(0);
    match bits {
        0 => {}
        1..=7 => out.push(narrow(tail(7))),
        _ => out.push(wide(tail(15))),
    }
}

fn take_wide(line: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(SCENE_BYTES);
    let (mut held, mut bits) = (0u32, 0u32);
    let mut ended = false;
    let mut last = 0;
    for c in line.chars() {
        let (v, n) = bits_of(c)?;
        if ended {
            return None;
        }
        ended = n == 7;
        last = n;
        held = (held << n) | u32::from(v);
        bits += n;
        while bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((held >> bits) & 0xFF).ok()?);
        }
        held &= (1 << bits) - 1;
    }
    // What is left only fills the last character, and is ones.
    (held == (1 << bits) - 1 && bits < last.max(1)).then_some(out)
}

impl Armor {
    /// Every armor.
    pub const ALL: [Self; 3] = [Self::B94, Self::Z85, Self::B32768];

    /// Its name on the first line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::B94 => "b94",
            Self::Z85 => "z85",
            Self::B32768 => "b32768",
        }
    }

    /// The armor called `name`.
    #[must_use]
    pub fn by_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Characters that carry `len` bytes of one scene.
    #[must_use]
    pub const fn in_line(self, len: usize) -> usize {
        match self {
            Self::B94 => len / 9 * 11 + digits_for(len % 9, 94),
            Self::Z85 => len / 4 * 5 + digits_for(len % 4, 85),
            Self::B32768 => (len * 8).div_ceil(15),
        }
    }

    /// Characters of the whole text of `len` bytes, its last line end left
    /// out. `film` says that the bytes are a QR video.
    #[must_use]
    pub fn length(self, len: u64, film: bool) -> u64 {
        let scene = SCENE_BYTES as u64;
        let line = |n: u64| self.in_line(usize::try_from(n).unwrap_or(0)) as u64;
        if self.is_short(len, film) {
            return SHORT.len() as u64 + line(len - MAGIC.len() as u64);
        }
        (HEAD.len() + self.name().len() + 1 + FOOT.len() + 64) as u64
            + len / scene * line(scene)
            + line(len % scene)
            + len.div_ceil(scene)
    }

    fn is_short(self, len: u64, film: bool) -> bool {
        self == Self::B94 && film && len <= SCENE_BYTES as u64 && len >= MAGIC.len() as u64
    }

    fn put(self, scene: &[u8]) -> String {
        let mut out = String::with_capacity(3 * self.in_line(scene.len()));
        match self {
            Self::B94 => NINES.put(scene, &mut out, |d| char::from(d + b'!')),
            Self::Z85 => FOURS.put(scene, &mut out, |d| {
                char::from(Z85.get(usize::from(d)).copied().unwrap_or(b'0'))
            }),
            Self::B32768 => put_wide(scene, &mut out),
        }
        out
    }

    fn take(self, line: &str) -> Option<Vec<u8>> {
        match self {
            Self::B94 => NINES.take(line, |c| c.checked_sub(b'!').filter(|d| *d < 94)),
            Self::Z85 => FOURS.take(line, |c| {
                Z85.iter()
                    .position(|z| *z == c)
                    .and_then(|i| u8::try_from(i).ok())
            }),
            Self::B32768 => take_wide(line),
        }
    }

    /// Write what `bytes` gives as text.
    ///
    /// # Errors
    ///
    /// [`ArmorError::Io`].
    pub fn write(self, bytes: &mut dyn Read, out: &mut dyn Write) -> Result<(), ArmorError> {
        let mut scene = read_scene(bytes)?;
        let mut next = read_scene(bytes)?;
        let short = next.is_empty() && self.is_short(scene.len() as u64, scene.starts_with(&MAGIC));
        if let Some(rest) = scene.strip_prefix(&MAGIC).filter(|_| short) {
            write!(out, "{SHORT}{}", self.put(rest))?;
            return Ok(());
        }
        writeln!(out, "{HEAD}{}", self.name())?;
        let mut hasher = hasher();
        while !scene.is_empty() {
            hasher.update(&scene);
            writeln!(out, "{}", self.put(&scene))?;
            scene = std::mem::take(&mut next);
            if scene.len() == SCENE_BYTES {
                next = read_scene(bytes)?;
            }
        }
        writeln!(out, "{FOOT}{}", hex::encode(hasher.finalize()))?;
        Ok(())
    }
}

fn hasher() -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"BDLM_TEXT_V1");
    h
}

/// The next scene: as many bytes as a line carries, fewer at the end.
fn read_scene(bytes: &mut dyn Read) -> Result<Vec<u8>, ArmorError> {
    let mut scene = Vec::with_capacity(SCENE_BYTES);
    bytes.take(SCENE_BYTES as u64).read_to_end(&mut scene)?;
    Ok(scene)
}

/// Whether a text that begins with `head` is an armored one.
#[must_use]
pub fn is_armored(head: &[u8]) -> bool {
    head.starts_with(HEAD.as_bytes()) || head.starts_with(SHORT.as_bytes())
}

/// The next line without its end; `None` at the end of the text.
fn next_line(text: &mut dyn BufRead) -> Result<Option<String>, ArmorError> {
    let mut line = Vec::new();
    text.take(LONGEST_LINE).read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Ok(None);
    }
    if line.pop_if(|b| *b == b'\n').is_none() && line.len() as u64 == LONGEST_LINE {
        return Err(ArmorError::Frame);
    }
    line.pop_if(|b| *b == b'\r');
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| ArmorError::Frame)
}

/// Read an armored text into the bytes it was written from. Returns the
/// armor and how many bytes there were. What was written to `out` counts
/// only when this succeeds.
///
/// # Errors
///
/// [`ArmorError`] for a text no bytes give. One character changed anywhere
/// in a text of more than one line is found here; in a single line it is
/// found when the QR video plays, for it is held to its content.
pub fn read(text: &mut dyn BufRead, out: &mut dyn Write) -> Result<(Armor, u64), ArmorError> {
    let first = next_line(text)?.ok_or(ArmorError::Frame)?;
    if let Some(rest) = first.strip_prefix(SHORT) {
        let scene = Armor::B94
            .take(rest)
            .filter(|s| s.len() <= SCENE_BYTES - MAGIC.len())
            .ok_or(ArmorError::Line(1))?;
        if next_line(text)?.is_some_and(|l| !l.trim().is_empty()) {
            return Err(ArmorError::Line(2));
        }
        out.write_all(&MAGIC)?;
        out.write_all(&scene)?;
        return Ok((Armor::B94, (MAGIC.len() + scene.len()) as u64));
    }
    let armor = first
        .strip_prefix(HEAD)
        .and_then(Armor::by_name)
        .ok_or(ArmorError::Frame)?;
    let mut hasher = hasher();
    let (mut n, mut len, mut whole) = (1u64, 0u64, true);
    loop {
        n += 1;
        let line = next_line(text)?.ok_or(ArmorError::Frame)?;
        if let Some(named) = line.strip_prefix(FOOT) {
            if named != hex::encode(hasher.finalize()) {
                return Err(ArmorError::Commitment);
            }
            break;
        }
        let scene = armor
            .take(&line)
            .filter(|s| whole && !s.is_empty() && s.len() <= SCENE_BYTES)
            .ok_or(ArmorError::Line(n))?;
        whole = scene.len() == SCENE_BYTES;
        hasher.update(&scene);
        out.write_all(&scene)?;
        len += scene.len() as u64;
    }
    if next_line(text)?.is_some_and(|l| !l.trim().is_empty()) {
        return Err(ArmorError::Line(n + 1));
    }
    Ok((armor, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(n: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9u32 | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 11) as u8
            })
            .collect()
    }

    fn text(armor: Armor, bytes: &[u8]) -> String {
        let mut out = Vec::new();
        armor.write(&mut { bytes }, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn back(text: &str) -> Result<Vec<u8>, ArmorError> {
        let mut out = Vec::new();
        read(&mut text.as_bytes(), &mut out).map(|_| out)
    }

    #[test]
    fn an_armor_round_trips_and_one_changed_character_is_refused() {
        for armor in Armor::ALL {
            for n in (0..40).chain([2_910, 2_911, 2_912, 5_822, 9_000]) {
                let b = bytes(n);
                let t = text(armor, &b);
                assert_eq!(back(&t).as_deref(), Ok(&b[..]), "{armor:?} {n}");
                assert_eq!(
                    armor.length(n as u64, false),
                    t.trim_end().chars().count() as u64
                );
            }
            // Every character of a line, changed for its neighbour.
            let b = bytes(3_000);
            let t: Vec<char> = text(armor, &b).chars().collect();
            for at in (0..t.len()).step_by(7) {
                let mut other = t.clone();
                other[at] = match other[at] {
                    '\n' => 'x',
                    c => char::from_u32(u32::from(c) ^ 1).unwrap(),
                };
                let other: String = other.into_iter().collect();
                assert!(back(&other).is_err(), "{armor:?} at {at}");
            }
            // A text cut short, or with a line too many.
            let t = text(armor, &b);
            assert!(back(&t[..t.len() - 70]).is_err());
            assert!(back(&format!("{t}more")).is_err());
        }
    }

    #[test]
    fn one_tail_has_one_spelling() {
        // Bits past the last byte are ones, and seven bits alone are no byte.
        let two = [0xABu8, 0xCD];
        let mut held = String::new();
        put_wide(&two, &mut held);
        assert_eq!(held.chars().count(), 2);
        let first = held.chars().next().unwrap();
        for wrong in [narrow(0b011_1110), narrow(0)] {
            assert_eq!(take_wide(&format!("{first}{wrong}")), None);
        }
        assert_eq!(take_wide(&held).unwrap(), two);
        assert_eq!(take_wide(&narrow(127).to_string()), None);
        // Every value of 15 bits is one character and comes back.
        for v in 0..=0x7FFF {
            assert_eq!(bits_of(wide(v)), Some((v, 15)));
        }
    }

    /// Written by version 5.0.1 of the `base32768` package.
    #[test]
    fn the_wide_line_is_the_one_its_package_writes() {
        let long: Vec<u8> = (0..16).chain(250..254).collect();
        for (bytes, line) in [
            (&[0xAB, 0xCD][..], &[0x7C46u32, 0x029F][..]),
            (&[1, 2, 3, 4, 5, 6, 7], &[0x0761, 0x07C1, 0x0780, 0x86DF]),
            (
                &long,
                &[
                    0x04A0, 0x66E0, 0x86E0, 0x76C0, 0x5EA0, 0x4A68, 0x3C58, 0x2CCE, 0x259D, 0x655F,
                    0x45FF,
                ],
            ),
        ] {
            let mut out = String::new();
            put_wide(bytes, &mut out);
            let codes: Vec<u32> = out.chars().map(u32::from).collect();
            assert_eq!(codes, line);
            assert_eq!(take_wide(&out).as_deref(), Some(bytes));
        }
    }

    #[test]
    fn every_armor_line_is_one_scene() {
        for (armor, most) in [
            (Armor::B94, 3_558),
            (Armor::Z85, 3_639),
            (Armor::B32768, 1_553),
        ] {
            assert_eq!(armor.in_line(SCENE_BYTES), most);
            let b = bytes(SCENE_BYTES * 3 + 100);
            let t = text(armor, &b);
            let lines: Vec<&str> = t.lines().collect();
            assert_eq!(lines.len(), 1 + 4 + 1);
            for (line, scene) in lines[1..5].iter().zip(b.chunks(SCENE_BYTES)) {
                assert_eq!(line.chars().count(), armor.in_line(scene.len()));
                assert_eq!(armor.take(line).unwrap(), scene);
            }
        }
    }

    #[test]
    fn the_z85_armor_of_a_mebibyte_is_a_quarter_larger_and_no_more() {
        let b = bytes(1 << 20);
        let t = text(Armor::Z85, &b);
        assert!(t.is_ascii());
        // A quarter, and beside it one character a scene that is no multiple
        // of four, the line ends and the two frame lines.
        let scenes = b.len().div_ceil(SCENE_BYTES);
        assert!(t.len() <= b.len() / 4 * 5 + 2 * scenes + 100, "{}", t.len());
        assert!((t.len() as f64) < b.len() as f64 * 1.2511);
    }

    #[test]
    fn the_b32768_armor_takes_sixteen_bits_for_fifteen() {
        let b = bytes(SCENE_BYTES * 15);
        let t = text(Armor::B32768, &b);
        let body: Vec<&str> = t.lines().skip(1).take(15).collect();
        let units: usize = body.iter().map(|l| l.encode_utf16().count()).sum();
        // Every character is one unit of sixteen bits and carries fifteen.
        assert_eq!(units, body.iter().map(|l| l.chars().count()).sum::<usize>());
        assert_eq!(units, 15 * (SCENE_BYTES * 8).div_ceil(15));
        assert!(units * 15 >= b.len() * 8 && units * 15 < b.len() * 8 + 15 * 15);
    }

    #[test]
    fn a_video_of_one_scene_is_one_line() {
        let film = [&MAGIC[..], &bytes(200)].concat();
        let t = text(Armor::B94, &film);
        assert!(t.starts_with(SHORT) && !t.contains('\n'));
        assert_eq!(t.len() as u64, Armor::B94.length(film.len() as u64, true));
        assert_eq!(back(&t).unwrap(), film);
        // In the other alphabets, and longer than a scene, it has its frame.
        assert!(text(Armor::Z85, &film).starts_with(HEAD));
        let long = [&MAGIC[..], &bytes(SCENE_BYTES)].concat();
        assert!(text(Armor::B94, &long).starts_with(HEAD));
        assert_eq!(back(&text(Armor::B94, &long)).unwrap(), long);
    }
}
