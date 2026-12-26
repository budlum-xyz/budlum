//! Looking for a word in one's own files.
//!
//! The index knows of every file which three letters stand beside each other
//! in it. It is made on the device from text the device read, and lies in the
//! circle as a file of the wallet's own, sealed like any other: a new device
//! takes it from there and reads no file again. A search is answered from it
//! on the device, so what was looked for leaves in no form.

use crate::{is_own, read_text};
use bud_circle::circle::{Circle, CircleError, New};
use bud_circle::shelf::Kit;
use bud_core::circle_book::{Fate, Files, Id};
use std::collections::{BTreeMap, BTreeSet};

/// The media type of a part of the index.
const INDEX_KIND: &str = "application/vnd.budlum.index";
/// A device joins its own parts when it has more than so many.
const MOST_PARTS: usize = 8;
const MAGIC: &[u8] = b"BSI1";

/// Three letters, the first in the high bits.
type Gram = u64;

fn gram(letters: [char; 3]) -> Gram {
    letters
        .iter()
        .fold(0, |sum, c| (sum << 21) | u64::from(u32::from(*c)))
}

/// The letters a search compares: small, and without the marks people leave
/// out when they type. The four letters i of Turkish are one here.
fn folded(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    for c in text.chars().flat_map(char::to_lowercase) {
        let c = match c {
            // The dotless i.
            '\u{131}' | 'î' | 'í' | 'ì' | 'ï' => 'i',
            '\u{e7}' => 'c',
            '\u{15f}' => 's',
            '\u{11f}' => 'g',
            '\u{f6}' | 'ó' | 'ò' | 'ô' | 'õ' => 'o',
            '\u{fc}' | 'ú' | 'ù' | 'û' => 'u',
            'â' | 'á' | 'à' | 'ä' | 'ã' | 'å' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'ñ' => 'n',
            // What the dotted capital leaves beside its i.
            '\u{307}' => continue,
            c => c,
        };
        if c.is_alphanumeric() {
            word.push(c);
        } else if !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// The threes of a word, with a blank before it, so that its beginning can
/// be asked for.
fn grams(word: &str) -> impl Iterator<Item = Gram> + '_ {
    let next = || word.chars().chain([' ']);
    core::iter::once(' ')
        .chain(word.chars())
        .zip(next())
        .zip(next().skip(1))
        .map(|((a, b), c)| gram([a, b, c]))
}

/// What of a word a file must have.
enum Asked {
    /// All of these threes.
    All(Vec<Gram>),
    /// A three between these two.
    Between(Gram, Gram),
}

fn asked(word: &str) -> Asked {
    let letters: Vec<char> = word.chars().collect();
    match *letters.as_slice() {
        [a] => Asked::Between(gram([' ', a, '\0']), gram([' ', a, char::MAX])),
        [a, b] => Asked::Between(gram([a, b, '\0']), gram([a, b, char::MAX])),
        _ => Asked::All(
            letters
                .windows(3)
                .filter_map(|w| <[char; 3]>::try_from(w).ok())
                .map(gram)
                .collect(),
        ),
    }
}

/// One part of the index: files, and for each three the files that have it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Part {
    files: Vec<Id>,
    grams: BTreeMap<Gram, Vec<u32>>,
}

fn put(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).unwrap_or(0) | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0));
}

fn take(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (first, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u64::from(first & 0x7f).checked_shl(shift)?;
        if first & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

impl Part {
    fn add(&mut self, file: Id, all: BTreeSet<Gram>) {
        let Ok(at) = u32::try_from(self.files.len()) else {
            return;
        };
        self.files.push(file);
        for gram in all {
            self.grams.entry(gram).or_default().push(at);
        }
    }

    /// The part without the files `keep` refuses.
    fn kept(&self, keep: impl Fn(&Id) -> bool, into: &mut Self) {
        let mut moved = BTreeMap::new();
        for (at, file) in (0u32..).zip(&self.files) {
            if keep(file) && !into.files.contains(file) {
                if let Ok(to) = u32::try_from(into.files.len()) {
                    moved.insert(at, to);
                    into.files.push(*file);
                }
            }
        }
        for (gram, at) in &self.grams {
            let there: Vec<u32> = at.iter().filter_map(|a| moved.get(a).copied()).collect();
            if !there.is_empty() {
                into.grams.entry(*gram).or_default().extend(there);
            }
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put(&mut out, self.files.len() as u64);
        for file in &self.files {
            out.extend_from_slice(file);
        }
        put(&mut out, self.grams.len() as u64);
        let mut before = 0;
        for (gram, at) in &self.grams {
            put(&mut out, gram.wrapping_sub(before));
            before = *gram;
            put(&mut out, at.len() as u64);
            let mut last = 0;
            for a in at {
                put(&mut out, u64::from(a.wrapping_sub(last)));
                last = *a;
            }
        }
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes.strip_prefix(MAGIC)?;
        let rest = &mut rest;
        let mut part = Self::default();
        for _ in 0..take(rest)? {
            let (file, tail) = rest.split_first_chunk()?;
            part.files.push(*file);
            *rest = tail;
        }
        let mut gram = 0u64;
        for _ in 0..take(rest)? {
            gram = gram.checked_add(take(rest)?)?;
            let mut at = Vec::new();
            let mut last = 0u32;
            for _ in 0..take(rest)? {
                last = last.checked_add(u32::try_from(take(rest)?).ok()?)?;
                if usize::try_from(last).ok()? >= part.files.len() {
                    return None;
                }
                at.push(last);
            }
            part.grams.insert(gram, at);
        }
        rest.is_empty().then_some(part)
    }

    fn having(&self, word: &str) -> BTreeSet<u32> {
        match asked(word) {
            Asked::Between(from, to) => self
                .grams
                .range(from..=to)
                .flat_map(|(_, at)| at.iter().copied())
                .collect(),
            Asked::All(all) => {
                let mut left: Option<BTreeSet<u32>> = None;
                for gram in all {
                    let at: BTreeSet<u32> = self
                        .grams
                        .get(&gram)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|a| left.as_ref().is_none_or(|l| l.contains(a)))
                        .collect();
                    left = Some(at);
                }
                left.unwrap_or_default()
            }
        }
    }
}

/// The index of a circle on this device.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// The parts in the circle, by their version, and who wrote them.
    parts: BTreeMap<Id, (u32, Part)>,
    /// What was read since.
    fresh: Part,
}

impl Index {
    /// Takes in the parts that came into the circle and lets go of those
    /// that left it. No file is read for it.
    ///
    /// # Errors
    ///
    /// [`CircleError`] when a part cannot be fetched.
    pub fn refresh(&mut self, kit: &mut Kit<'_>, circle: &mut Circle) -> Result<(), CircleError> {
        let files = circle.files();
        let there: BTreeMap<Id, u32> = files
            .standing()
            .filter(|row| row.version.kind == INDEX_KIND)
            .map(|row| (row.version.version, row.device))
            .collect();
        self.parts.retain(|version, _| there.contains_key(version));
        for (version, device) in there {
            if self.parts.contains_key(&version) {
                continue;
            }
            let bytes = circle.read(kit, &version)?;
            // A part another program wrote is as if it were not there.
            let part = Part::from_bytes(&bytes).unwrap_or_default();
            self.parts.insert(version, (device, part));
        }
        Ok(())
    }

    fn has(&self, version: &Id) -> bool {
        self.fresh.files.contains(version)
            || self.parts.values().any(|(_, p)| p.files.contains(version))
    }

    /// The files no part knows yet, the newest first.
    #[must_use]
    pub fn unread(&self, files: &Files) -> Vec<Id> {
        let mut out: Vec<(u64, Id)> = files
            .standing()
            .filter(|row| !is_own(&row.version.kind) && !self.has(&row.version.version))
            .map(|row| (row.version.said, row.version.version))
            .collect();
        out.sort_unstable_by(|a, b| b.cmp(a));
        out.into_iter().map(|(_, id)| id).collect()
    }

    /// Takes in one file: its name, and `text`, what this device could read
    /// of it.
    pub fn learn(&mut self, version: Id, name: &str, text: &str) {
        if self.has(&version) {
            return;
        }
        let mut all = BTreeSet::new();
        for word in folded(name).iter().chain(&folded(text)) {
            all.extend(grams(word));
        }
        self.fresh.add(version, all);
    }

    /// Reads the files no part knows yet, at most `most` of them.
    ///
    /// # Errors
    ///
    /// [`CircleError`] when a file cannot be fetched.
    pub fn read_new(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        most: usize,
    ) -> Result<usize, CircleError> {
        let files = circle.files();
        let mut done = 0usize;
        for version in self.unread(&files).into_iter().take(most) {
            let Some(row) = files.row(&version) else {
                continue;
            };
            let content = circle.read(kit, &version)?;
            let text = read_text::text_of(&row.version.kind, &content).unwrap_or_default();
            self.learn(version, &row.version.name, &text);
            done = done.saturating_add(1);
        }
        Ok(done)
    }

    /// Puts what was read into the circle, among the files that wait for a
    /// volume. This device's own parts are written again without the files
    /// that were deleted since, and joined when they are many.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn keep(&mut self, kit: &mut Kit<'_>, circle: &mut Circle) -> Result<bool, CircleError> {
        let files = circle.files();
        let stays = |id: &Id| {
            files
                .row(id)
                .is_some_and(|row| !matches!(row.fate, Fate::Gone(_)))
        };
        let me = circle.device();
        let own: Vec<Id> = self
            .parts
            .iter()
            .filter(|(_, (device, _))| *device == me)
            .map(|(version, _)| *version)
            .collect();
        let join = own.len() >= MOST_PARTS;
        let over: Vec<Id> = own
            .into_iter()
            .filter(|v| {
                join || self
                    .parts
                    .get(v)
                    .is_some_and(|(_, p)| !p.files.iter().all(stays))
            })
            .collect();
        if over.is_empty() && self.fresh.files.is_empty() {
            return Ok(false);
        }
        let mut part = Part::default();
        for version in &over {
            if let Some((_, old)) = self.parts.get(version) {
                old.kept(stays, &mut part);
            }
        }
        self.fresh.kept(|_| true, &mut part);
        if !part.files.is_empty() {
            let new = New {
                name: "index".into(),
                kind: INDEX_KIND.into(),
                time: 0,
                over: Vec::new(),
            };
            let version = circle.add(kit, new, part.to_bytes())?;
            self.parts.insert(version, (me, part));
        }
        // The old ones held words of a deleted file: they go for good.
        if !over.is_empty() {
            circle.delete(&over, kit.now)?;
        }
        for version in over {
            self.parts.remove(&version);
        }
        self.fresh = Part::default();
        Ok(true)
    }

    /// The files that stand and have every word of `query`, or a word that
    /// holds it. Three letters beside each other are much of a word and not
    /// all of it: a file can be here that has them in another order.
    #[must_use]
    pub fn search(&self, files: &Files, query: &str) -> Vec<Id> {
        let words = folded(query);
        if words.is_empty() {
            return Vec::new();
        }
        let mut found = BTreeSet::new();
        for part in self.parts.values().map(|(_, p)| p).chain([&self.fresh]) {
            let mut left: Option<BTreeSet<u32>> = None;
            for word in &words {
                let having = part.having(word);
                left = Some(match left {
                    None => having,
                    Some(left) => left.intersection(&having).copied().collect(),
                });
            }
            for at in left.unwrap_or_default() {
                let file = usize::try_from(at).ok().and_then(|at| part.files.get(at));
                found.extend(file.copied());
            }
        }
        let mut out: Vec<(u64, Id)> = files
            .standing()
            .filter(|row| found.contains(&row.version.version))
            .map(|row| (row.version.said, row.version.version))
            .collect();
        out.sort_unstable_by(|a, b| b.cmp(a));
        out.into_iter().map(|(_, id)| id).collect()
    }
}

/// Whether a file really has the words, for a device that has it at hand.
#[must_use]
pub fn confirms(name: &str, text: &str, query: &str) -> bool {
    let there: Vec<String> = folded(name).into_iter().chain(folded(text)).collect();
    folded(query)
        .iter()
        .all(|word| there.iter().any(|t| t.contains(word.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_reads_back_and_refuses_other_bytes() {
        let mut part = Part::default();
        for (n, text) in ["bir iki", "iki \u{fc}\u{e7}", "d\u{f6}rt"]
            .iter()
            .enumerate()
        {
            let all = folded(text)
                .iter()
                .flat_map(|w| grams(w).collect::<Vec<_>>())
                .collect();
            part.add([u8::try_from(n).unwrap(); 16], all);
        }
        let bytes = part.to_bytes();
        assert_eq!(Part::from_bytes(&bytes), Some(part.clone()));
        assert_eq!(Part::from_bytes(&bytes[..bytes.len() - 1]), None);
        assert_eq!(part.having("iki").len(), 2);
        assert_eq!(part.having("uc").len(), 1);
        assert_eq!(part.having("d").len(), 1);
        assert!(part.having("besinci").is_empty());
    }

    #[test]
    fn the_letters_people_leave_out_do_not_matter() {
        assert_eq!(
            folded("ISPARTA'da \u{c7}\u{131}\u{11f} \u{130}zi"),
            ["isparta", "da", "cig", "izi"]
        );
        assert!(confirms(
            "Rapor.pdf",
            "\u{c7}I\u{11e} d\u{fc}\u{15f}t\u{fc}",
            "cig dus"
        ));
        assert!(!confirms("Rapor.pdf", "\u{e7}\u{131}\u{11f}", "sel"));
    }
}
