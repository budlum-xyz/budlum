//! `bud import`: the archive Google Takeout or iCloud gives.
//!
//! An archive is read as it streams, twice: first the small files beside the
//! pictures, which hold the date, the place and the star, then the pictures.
//! Nothing is unpacked onto the disk. A picture that lies in three albums is
//! taken in once.
//!
//! In a zip the oldest file comes first, so an edit finds what it was made
//! of in the circle already; what the machine sees shared between two files
//! is stored once whatever their order.

use crate::about::About;
use crate::kind_of;
use bud_circle::circle::{Circle, CircleError, New};
use bud_circle::shelf::Kit;
use bud_core::circle_book::Id;
use bud_core::content_id::ContentId;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::{Path, PathBuf};

/// The longest file that is taken from an archive.
pub const LONGEST: u64 = 4 << 30;
/// The longest file beside a picture.
const LONGEST_SIDE: u64 = 16 << 20;
/// Files that were read leave for the network at this many bytes, so that an
/// archive never lies in memory whole.
const BATCH: usize = 64 << 20;

/// Why an import stopped. What was taken in before stays.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// The circle.
    #[error(transparent)]
    Circle(#[from] CircleError),
    /// The archive.
    #[error("{0}: {1}")]
    Archive(PathBuf, io::Error),
}

/// What an import did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    /// Files taken in.
    pub files: usize,
    /// Files that were there already, in the circle or in another album.
    pub known: usize,
    /// Files that got their date or place from a file beside them.
    pub dated: usize,
    /// Names that could not be read: locked, broken or too long.
    pub left: Vec<String>,
}

#[derive(Deserialize)]
struct Side {
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "photoTakenTime")]
    taken: Option<Stamp>,
    #[serde(rename = "geoData")]
    place: Option<Point>,
    #[serde(rename = "geoDataExif")]
    exif: Option<Point>,
    #[serde(default)]
    favorited: bool,
}

#[derive(Deserialize)]
struct Stamp {
    timestamp: String,
}

#[derive(Deserialize)]
struct Point {
    #[serde(default)]
    latitude: f64,
    #[serde(default)]
    longitude: f64,
}

impl Point {
    /// Takeout writes 0, 0 where it knows no place.
    fn millionths(&self) -> Option<(i32, i32)> {
        let known = self.latitude.abs() <= 90.0
            && self.longitude.abs() <= 180.0
            && (self.latitude != 0.0 || self.longitude != 0.0);
        #[allow(clippy::cast_possible_truncation, reason = "both are below 2^31")]
        known.then(|| {
            (
                (self.latitude * 1e6).round() as i32,
                (self.longitude * 1e6).round() as i32,
            )
        })
    }
}

/// What Takeout's file beside a picture says, and the picture's own name.
#[must_use]
pub fn sidecar(bytes: &[u8]) -> Option<(String, About)> {
    let side: Side = serde_json::from_slice(bytes).ok()?;
    let taken = side.taken.and_then(|t| t.timestamp.parse().ok());
    let place = side
        .place
        .and_then(|p| p.millionths())
        .or_else(|| side.exif.and_then(|p| p.millionths()));
    let about = About {
        taken,
        place,
        words: side.description,
        starred: side.favorited,
    };
    (about.taken.is_some() || about.says()).then_some((side.title, about))
}

/// The name of the picture a side file's own name points at. Takeout cuts
/// long names and puts the number of a second `a.jpg` in one of two places.
#[must_use]
pub fn beside(side: &str) -> Option<String> {
    let stem = side.strip_suffix(".json")?;
    let (stem, number) = match stem.strip_suffix(')').and_then(|s| s.rsplit_once('(')) {
        Some((rest, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            (rest, format!("({n})"))
        }
        _ => (stem, String::new()),
    };
    // `.supplemental-metadata`, or as much of it as the length left.
    const TAIL: &str = "supplemental-metadata";
    let stem = match stem.rsplit_once('.') {
        Some((rest, tail)) if !tail.is_empty() && TAIL.starts_with(tail) && rest.contains('.') => {
            rest
        }
        _ => stem,
    };
    if number.is_empty() {
        return Some(stem.to_owned());
    }
    Some(match stem.rsplit_once('.') {
        Some((name, end)) => format!("{name}{number}.{end}"),
        None => format!("{stem}{number}"),
    })
}

/// iCloud's `Photo Details.csv`: a picture's name, its date and its star.
///
/// Convenience: `fuzz/fuzz_targets/bud_import_sidecar_decode.rs` reads with
/// it.
#[must_use]
pub fn details(text: &str) -> BTreeMap<String, About> {
    let mut lines = text.lines();
    let Some(head) = lines.next() else {
        return BTreeMap::new();
    };
    let head = fields(head.trim_start_matches('\u{feff}'));
    let column = |name: &str| head.iter().position(|h| h == name);
    let (Some(name), Some(date)) = (column("imgName"), column("originalCreationDate")) else {
        return BTreeMap::new();
    };
    let star = column("favorite");
    lines
        .filter_map(|line| {
            let row = fields(line);
            let about = About {
                taken: row.get(date).and_then(|d| apple_date(d)),
                starred: star.and_then(|s| row.get(s)).is_some_and(|s| s == "yes"),
                ..About::default()
            };
            Some((row.get(name)?.clone(), about))
        })
        .collect()
}

/// The fields of a line of a table with commas.
fn fields(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    let mut letters = line.chars().peekable();
    while let Some(c) = letters.next() {
        match c {
            '"' if quoted && letters.peek() == Some(&'"') => {
                letters.next();
                if let Some(last) = out.last_mut() {
                    last.push('"');
                }
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            c => {
                if let Some(last) = out.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    out
}

/// `Friday December 21,2018 1:42 AM GMT` in seconds.
fn apple_date(text: &str) -> Option<u64> {
    let text = text.replace(',', " ");
    let mut words = text.split_whitespace().skip(1);
    let month = words.next()?;
    let month = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ]
    .iter()
    .position(|m| *m == month)?;
    let month = u64::try_from(month).ok()?.checked_add(1)?;
    let day: u64 = words
        .next()?
        .parse()
        .ok()
        .filter(|d| (1..=31).contains(d))?;
    let year: u64 = words
        .next()?
        .parse()
        .ok()
        .filter(|y| (1970..10_000).contains(y))?;
    let (hour, minute) = words.next()?.split_once(':')?;
    let half = words.next()?;
    let hour: u64 = hour.parse().ok().filter(|h| (1..=12).contains(h))?;
    let hour = hour % 12 + if half == "PM" { 12 } else { 0 };
    let minute: u64 = minute.parse().ok().filter(|m| *m < 60)?;
    // Days since 1970 of a date of the Gregorian calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * shifted + 2) / 5 + day - 1;
    let days = days.checked_sub(719_468)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60)
}

/// What is known of the pictures, by the folder they lie in and their name.
#[derive(Default)]
struct Known {
    near: BTreeMap<(String, String), About>,
    /// By name alone: iCloud's tables do not say the folder, and Takeout
    /// spreads one folder over several archives.
    anywhere: BTreeMap<String, About>,
}

impl Known {
    fn of(&self, name: &str) -> Option<&About> {
        let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
        let look = |file: &str| {
            self.near
                .get(&(folder.to_owned(), file.to_owned()))
                .or_else(|| self.anywhere.get(file))
        };
        if let Some(about) = look(file) {
            return Some(about);
        }
        // An edited copy has no file of its own: it is `a-edited.jpg`, in
        // the language of the account.
        let (stem, end) = file.rsplit_once('.')?;
        let (first, _) = stem.rsplit_once('-')?;
        look(&format!("{first}.{end}"))
    }
}

/// One file of an archive while it streams.
type Visit<'a> = &'a mut dyn FnMut(&str, u64, &mut dyn Read) -> Result<bool, ImportError>;

fn at<T>(path: &Path, done: io::Result<T>) -> Result<T, ImportError> {
    done.map_err(|e| ImportError::Archive(path.to_owned(), e))
}

/// Goes through an archive. `first` orders the files where the archive can
/// be read in any order.
fn walk(
    path: &Path,
    first: Option<&dyn Fn(&str) -> u64>,
    left: &mut Vec<String>,
    visit: Visit<'_>,
) -> Result<(), ImportError> {
    let mut file = at(path, File::open(path))?;
    let mut magic = [0; 4];
    let read = at(path, file.read(&mut magic))?;
    at(path, file.rewind())?;
    let magic = magic.get(..read).unwrap_or(&[]);
    if magic.starts_with(b"PK") {
        let mut zip = at(
            path,
            zip::ZipArchive::new(BufReader::new(file)).map_err(io::Error::other),
        )?;
        let mut places: Vec<(u64, usize)> = Vec::new();
        for i in 0..zip.len() {
            let name = zip
                .name_for_index(i)
                .and_then(|n| Some(n.ok()?.into_owned()));
            places.push((first.zip(name).map_or(0, |(f, n)| f(&n)), i));
        }
        places.sort_unstable();
        for (_, i) in places {
            match zip.by_index(i) {
                Ok(mut entry) if entry.is_file() => {
                    let Ok(name) = entry.name().map(|n| n.into_owned()) else {
                        left.push(format!("{}: file {i}", path.display()));
                        continue;
                    };
                    let len = entry.size();
                    if !visit(&name, len, &mut entry)? {
                        left.push(name);
                    }
                }
                Ok(_) => {}
                // Locked with a password, or written in a way nobody uses.
                Err(_) => left.push(format!("{}: file {i}", path.display())),
            }
        }
        return Ok(());
    }
    let reader = BufReader::new(file);
    let reader: Box<dyn Read> = if magic.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(reader))
    } else {
        Box::new(reader)
    };
    let mut tar = tar::Archive::new(reader);
    for entry in at(path, tar.entries())? {
        let mut entry = at(path, entry)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let len = entry.size();
        if !visit(&name, len, &mut entry)? {
            left.push(name);
        }
    }
    Ok(())
}

/// `None` for a file that is longer than it may be or does not read.
fn whole(reader: &mut dyn Read, len: u64, most: u64) -> Option<Vec<u8>> {
    if len > most {
        return None;
    }
    let mut out = Vec::new();
    reader
        .take(most.saturating_add(1))
        .read_to_end(&mut out)
        .ok()?;
    (out.len() as u64 <= most).then_some(out)
}

fn is_table(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or(name);
    file.starts_with("Photo Details") && file.ends_with(".csv")
}

/// The name a file has in the circle.
fn name_of(name: &str) -> String {
    let name = name.strip_prefix("Takeout/").unwrap_or(name);
    name.split('/')
        .filter(|p| !matches!(*p, "" | "." | ".."))
        .collect::<Vec<_>>()
        .join("/")
}

/// Takes the files of `archives` into `circle`. All parts of one export go
/// together: the date of a picture can lie in another part than the picture.
///
/// # Errors
///
/// [`ImportError`].
pub fn import(
    kit: &mut Kit<'_>,
    circle: &mut Circle,
    archives: &[PathBuf],
) -> Result<Imported, ImportError> {
    let mut did = Imported::default();
    let mut known = Known::default();
    let mut sides: BTreeSet<String> = BTreeSet::new();
    for path in archives {
        walk(path, None, &mut Vec::new(), &mut |name, len, reader| {
            let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
            if is_table(name) {
                if let Some(bytes) = whole(reader, len, LONGEST_SIDE) {
                    known
                        .anywhere
                        .extend(details(&String::from_utf8_lossy(&bytes)));
                    sides.insert(name.to_owned());
                }
            } else if let Some(picture) = beside(file) {
                let side = whole(reader, len, LONGEST_SIDE).and_then(|b| sidecar(&b));
                // Any other file of that kind is a file of the person's.
                if let Some((title, about)) = side {
                    sides.insert(name.to_owned());
                    for picture in [picture, title] {
                        known
                            .near
                            .insert((folder.to_owned(), picture.clone()), about.clone());
                        known
                            .anywhere
                            .entry(picture)
                            .or_insert_with(|| about.clone());
                    }
                }
            }
            Ok(true)
        })?;
    }
    let files = circle.files();
    let mut there: BTreeMap<[u8; 32], Id> = files
        .standing()
        .map(|row| (row.version.digest, row.version.version))
        .collect();
    let mut notes: BTreeMap<String, About> = BTreeMap::new();
    let mut waiting = 0usize;
    let when = |name: &str| known.of(name).and_then(|a| a.taken).unwrap_or(u64::MAX);
    for path in archives {
        let mut left = Vec::new();
        walk(path, Some(&when), &mut left, &mut |name, len, reader| {
            if sides.contains(name) {
                return Ok(true);
            }
            let Some(content) = whole(reader, len, LONGEST) else {
                return Ok(false);
            };
            let about = known.of(name);
            let digest = ContentId::public(&content).digest;
            let version = if let Some(version) = there.get(&digest) {
                did.known = did.known.saturating_add(1);
                *version
            } else {
                let name = name_of(name);
                let new = New {
                    kind: kind_of(&name).to_owned(),
                    name,
                    time: about.and_then(|a| a.taken).unwrap_or(kit.now),
                    over: Vec::new(),
                };
                waiting = waiting.saturating_add(content.len());
                let version = circle.add(kit, new, content)?;
                there.insert(digest, version);
                did.files = did.files.saturating_add(1);
                version
            };
            if let Some(about) = about {
                did.dated = did.dated.saturating_add(1);
                if about.says() {
                    notes.insert(hex::encode(version), about.clone());
                }
            }
            if waiting >= BATCH {
                circle.flush(kit)?;
                waiting = 0;
            }
            Ok(true)
        })?;
        did.left.extend(left);
    }
    About::keep(kit, circle, &notes)?;
    circle.flush(kit)?;
    Ok(did)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_side_file_finds_its_picture_by_every_name_takeout_gives() {
        for (side, picture) in [
            ("a.jpg.json", "a.jpg"),
            ("a.jpg.supplemental-metadata.json", "a.jpg"),
            ("a.jpg.supplemental-me.json", "a.jpg"),
            ("a.jpg(1).json", "a(1).jpg"),
            ("a.jpg.supplemental-metadata(2).json", "a(2).jpg"),
            ("metadata.json", "metadata"),
        ] {
            assert_eq!(beside(side).as_deref(), Some(picture), "{side}");
        }
        assert_eq!(beside("a.jpg"), None);
    }

    #[test]
    fn a_table_of_icloud_reads() {
        let text = "imgName,fileChecksum,favorite,hidden,deleted,originalCreationDate,viewCount,importDate\n\
                    IMG_1.HEIC,x,yes,no,no,\"Friday December 21,2018 1:42 AM GMT\",1,\"Friday December 21,2018 1:42 AM GMT\"\n\
                    IMG_2.MOV,x,no,no,no,\"Thursday January 1,1970 12:00 AM GMT\",1,\"\"\n";
        let all = details(text);
        assert_eq!(all["IMG_1.HEIC"].taken, Some(1_545_356_520));
        assert!(all["IMG_1.HEIC"].starred);
        assert_eq!(all["IMG_2.MOV"].taken, Some(0));
        assert_eq!(details("a,b\n1,2"), BTreeMap::new());
    }
}
