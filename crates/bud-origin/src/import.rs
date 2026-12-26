//! The list of an edit made in another program: OpenTimelineIO, FCPXML and
//! EDL (CMX 3600).
//!
//! A list names clips and says which part of each stands where. The clips
//! are looked for in the person's archive by their file names; one that is
//! not there is named, and no record is made without it. What the list says
//! and a record cannot, a filter of that program or a speed that changes, is
//! named as well: nobody is told that the edit is whole when it is not.

use crate::record::{Clip, Editor, Record, Source};
use crate::{Refusal, PLAIN};
use serde_json::Value;

/// The longest list that is read.
pub const LONGEST: usize = 64 << 20;
const MAX_EVENTS: usize = 100_000;
const MAX_DEPTH: usize = 64;

/// Why no record was made.
///
/// Convenience: the refusal of `read` and `record`, which
/// `crates/bud-home/src/deeds.rs` imports edits with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportRefusal {
    /// None of the three kinds.
    Unknown,
    /// A project some programs lock: it is theirs to open.
    Locked,
    /// A list with a broken place or time.
    Shape,
    /// The clips that are not in the archive, by name.
    Missing(Vec<String>),
    /// The list says more than a record can.
    Edit(Refusal),
}

/// One stretch of the edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The file it is cut from; `None` for a gap.
    pub clip: Option<String>,
    /// Where it begins in the source, as a time.
    pub from: Time,
    /// How long it is in the edit.
    pub lasts: Time,
    /// Its speed in thousandths; 1 000 is its own.
    pub speed: u64,
}

/// A list as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// What the edit is called.
    pub name: String,
    /// Its frames a second, as a fraction.
    pub rate: (u32, u32),
    /// Its picture, when the list says it.
    pub size: Option<(u16, u16)>,
    /// The first picture track.
    pub events: Vec<Event>,
    /// What was left out, in words.
    pub left: Vec<String>,
}

/// A time in seconds, as a fraction.
///
/// Convenience: the type of the times of an `Event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time {
    /// Over.
    pub over: u64,
    /// Under.
    pub under: u64,
}

impl Time {
    /// No time.
    pub const ZERO: Self = Self { over: 0, under: 1 };

    fn new(over: u64, under: u64) -> Result<Self, ImportRefusal> {
        if under == 0 {
            return Err(ImportRefusal::Shape);
        }
        let (mut a, mut b) = (over, under);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        let (over, under) = (over / a.max(1), under / a.max(1));
        // A day in the finest clock any of the programs uses.
        if under > 1 << 40 || over > 1 << 56 {
            return Err(ImportRefusal::Shape);
        }
        Ok(Self { over, under })
    }

    /// The frame that is shown then, at a rate.
    fn frame(self, rate: (u32, u32)) -> Result<u32, ImportRefusal> {
        let over = u128::from(self.over) * u128::from(rate.0);
        let under = u128::from(self.under) * u128::from(rate.1);
        // Half a frame up: a list that rounded its times still names the
        // frame its editor saw.
        u32::try_from((2 * over + under) / (2 * under).max(1)).map_err(|_| ImportRefusal::Shape)
    }

    fn less(self, other: Self) -> Result<Self, ImportRefusal> {
        let over = (u128::from(self.over) * u128::from(other.under))
            .checked_sub(u128::from(other.over) * u128::from(self.under))
            .ok_or(ImportRefusal::Shape)?;
        let under = u128::from(self.under) * u128::from(other.under);
        let (mut a, mut b) = (over, under);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        let small = |v: u128| u64::try_from(v / a.max(1)).map_err(|_| ImportRefusal::Shape);
        Self::new(small(over)?, small(under)?)
    }
}

/// Reads a list of any of the three kinds.
///
/// # Errors
///
/// [`ImportRefusal`].
pub fn read(bytes: &[u8]) -> Result<List, ImportRefusal> {
    if bytes.len() > LONGEST {
        return Err(ImportRefusal::Shape);
    }
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Err(if looks_locked(bytes) {
            ImportRefusal::Locked
        } else {
            ImportRefusal::Unknown
        });
    };
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.starts_with('{') {
        return otio(text);
    }
    if text.starts_with('<') {
        return fcpxml(text);
    }
    if text.lines().any(|l| l.starts_with("TITLE:")) || text.lines().any(is_event) {
        return edl(text);
    }
    Err(if looks_locked(bytes) {
        ImportRefusal::Locked
    } else {
        ImportRefusal::Unknown
    })
}

/// Whether bytes are spread as only a cipher spreads them, plain or written
/// in base 64: the projects of some phone editors are.
fn looks_locked(bytes: &[u8]) -> bool {
    if bytes.len() < 1_024 {
        return false;
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[usize::from(*b)] += 1;
    }
    let kinds = counts.iter().filter(|n| **n > 0).count();
    let most = counts.iter().max().copied().unwrap_or(0);
    let base64 = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b"+/=-_\r\n".contains(b));
    if base64 {
        return kinds >= 60 && most < bytes.len() / 24;
    }
    kinds > 200 && most < bytes.len() / 64
}

// ------------------------------------------------------------- OpenTimelineIO

fn schema(v: &Value) -> &str {
    v.get("OTIO_SCHEMA")
        .and_then(Value::as_str)
        .and_then(|s| s.split('.').next())
        .unwrap_or("")
}

/// A number of the list as a fraction: rates are written 23.976 and
/// 29.97002997.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "both ends are checked"
)]
fn rate_of(v: f64) -> Result<(u32, u32), ImportRefusal> {
    if !(1.0..=1_000.0).contains(&v) {
        return Err(ImportRefusal::Shape);
    }
    let whole = v.round();
    if (v - whole).abs() < 1e-6 {
        return Ok((whole as u32, 1));
    }
    let film = (v * 1.001).round();
    if (film / 1.001 - v).abs() < 1e-2 {
        return Ok((film as u32 * 1_000, 1_001));
    }
    Ok(((v * 1_000.0).round() as u32, 1_000))
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "both ends are checked"
)]
fn rational(v: Option<&Value>) -> Result<Time, ImportRefusal> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(Time::ZERO);
    };
    let number = |name| v.get(name).and_then(Value::as_f64);
    let (value, rate) = number("value")
        .zip(number("rate"))
        .ok_or(ImportRefusal::Shape)?;
    if !(0.0..1e13).contains(&value) {
        return Err(ImportRefusal::Shape);
    }
    let (over, under) = rate_of(rate)?;
    // Thousandths of a frame.
    Time::new(
        (value * 1_000.0).round() as u64 * u64::from(under),
        1_000 * u64::from(over),
    )
}

fn otio(text: &str) -> Result<List, ImportRefusal> {
    let all: Value = serde_json::from_str(text).map_err(|_| ImportRefusal::Unknown)?;
    if schema(&all) != "Timeline" {
        return Err(ImportRefusal::Unknown);
    }
    let name = |v: &Value| {
        v.get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let children = |v: &Value| -> Vec<Value> {
        v.get("children")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let tracks = all.get("tracks").map(children).unwrap_or_default();
    let mut left = Vec::new();
    let mut picture = None;
    for track in tracks {
        let kind = track.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "Video" && picture.is_none() {
            picture = Some(track);
        } else {
            left.push(format!("track \"{}\" ({kind})", name(&track)));
        }
    }
    let mut events = Vec::new();
    let mut rate = None;
    for item in children(&picture.ok_or(ImportRefusal::Shape)?) {
        if events.len() > MAX_EVENTS {
            return Err(ImportRefusal::Shape);
        }
        let range = item.get("source_range").filter(|r| !r.is_null());
        let reference = item
            .get("media_references")
            .and_then(|m| {
                m.get(
                    item.get("active_media_reference_key")
                        .and_then(Value::as_str)
                        .unwrap_or("DEFAULT_MEDIA"),
                )
            })
            .or_else(|| item.get("media_reference"))
            .filter(|r| !r.is_null());
        let available = reference
            .and_then(|r| r.get("available_range"))
            .filter(|r| !r.is_null());
        let range = range.or(available);
        let lasts = range.and_then(|r| r.get("duration"));
        let start = rational(range.and_then(|r| r.get("start_time")))?;
        match schema(&item) {
            "Clip" => {
                let first = rational(available.and_then(|r| r.get("start_time")))?;
                // The timecode a camera wrote is no place in its file.
                let from = start.less(first).unwrap_or(start);
                if rate.is_none() {
                    rate = lasts
                        .and_then(|d| d.get("rate"))
                        .and_then(Value::as_f64)
                        .map(rate_of)
                        .transpose()?;
                }
                let url = reference
                    .and_then(|r| r.get("target_url"))
                    .and_then(Value::as_str)
                    .map(file_name);
                let mut speed = 1_000;
                for effect in item
                    .get("effects")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let scalar = effect.get("time_scalar").and_then(Value::as_f64);
                    match scalar.filter(|_| schema(effect) == "LinearTimeWarp") {
                        Some(s) => speed = thousandths(s)?,
                        None => left.push(format!("effect \"{}\"", name(effect))),
                    }
                }
                events.push(Event {
                    clip: Some(url.unwrap_or_else(|| name(&item))),
                    from,
                    lasts: rational(lasts)?,
                    speed,
                });
            }
            "Gap" => events.push(Event {
                clip: None,
                from: Time::ZERO,
                lasts: rational(lasts)?,
                speed: 1_000,
            }),
            other => left.push(format!("{other} \"{}\"", name(&item))),
        }
    }
    Ok(List {
        name: name(&all),
        rate: rate.ok_or(ImportRefusal::Shape)?,
        size: None,
        events,
        left,
    })
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "both ends are checked"
)]
fn thousandths(speed: f64) -> Result<u64, ImportRefusal> {
    if (0.001..=1_000.0).contains(&speed) {
        Ok((speed * 1_000.0).round() as u64)
    } else {
        Err(ImportRefusal::Shape)
    }
}

/// The file at the end of a URL or a path of any system.
fn file_name(url: &str) -> String {
    let path = if url.contains("://") {
        url.split(['?', '#']).next().unwrap_or(url)
    } else {
        url
    };
    let last = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if !url.contains("://") && !url.contains('%') {
        return last.to_owned();
    }
    let mut out = Vec::new();
    let mut bytes = last.bytes();
    while let Some(b) = bytes.next() {
        let digits = bytes.as_slice_pair().filter(|_| b == b'%');
        if let Some(byte) = digits {
            bytes.nth(1);
            out.push(byte);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| last.to_owned())
}

/// The next two bytes as hexadecimal digits.
trait Pair {
    fn as_slice_pair(&self) -> Option<u8>;
}

impl Pair for core::str::Bytes<'_> {
    fn as_slice_pair(&self) -> Option<u8> {
        let mut ahead = self.clone();
        let digit = |b: u8| char::from(b).to_digit(16);
        let (a, b) = (digit(ahead.next()?)?, digit(ahead.next()?)?);
        u8::try_from(a * 16 + b).ok()
    }
}

// --------------------------------------------------------------------- FCPXML

/// One tag: its name, its words, and whether it opens, closes or both.
struct Tag<'a> {
    name: &'a str,
    words: Vec<(&'a str, String)>,
    opens: bool,
    closes: bool,
}

impl Tag<'_> {
    fn word(&self, name: &str) -> Option<&str> {
        self.words
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The tags of a document. Entities of its own are not expanded: a list
/// that needs them is refused with the word it stands in.
fn tags(text: &str) -> Result<Vec<Tag<'_>>, ImportRefusal> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find('<') {
        rest = rest.get(at + 1..).ok_or(ImportRefusal::Shape)?;
        if let Some(tail) = rest.strip_prefix("!--") {
            let end = tail.find("-->").ok_or(ImportRefusal::Shape)?;
            rest = tail.get(end + 3..).ok_or(ImportRefusal::Shape)?;
            continue;
        }
        if rest.starts_with(['!', '?']) {
            let end = rest.find('>').ok_or(ImportRefusal::Shape)?;
            rest = rest.get(end + 1..).ok_or(ImportRefusal::Shape)?;
            continue;
        }
        let closing = rest.starts_with('/');
        rest = rest.trim_start_matches('/');
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .ok_or(ImportRefusal::Shape)?;
        let (name, tail) = rest.split_at(end);
        rest = tail;
        let mut words = Vec::new();
        let alone = loop {
            rest = rest.trim_start();
            if let Some(tail) = rest.strip_prefix("/>") {
                rest = tail;
                break true;
            }
            if let Some(tail) = rest.strip_prefix('>') {
                rest = tail;
                break false;
            }
            let (word, tail) = rest.split_once('=').ok_or(ImportRefusal::Shape)?;
            let tail = tail.trim_start();
            let quote = tail
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\''))
                .ok_or(ImportRefusal::Shape)?;
            let tail = tail.get(1..).ok_or(ImportRefusal::Shape)?;
            let (value, tail) = tail.split_once(quote).ok_or(ImportRefusal::Shape)?;
            words.push((word.trim(), unescaped(value)));
            rest = tail;
        };
        if out.len() > 8 * MAX_EVENTS {
            return Err(ImportRefusal::Shape);
        }
        out.push(Tag {
            name,
            words,
            opens: !closing,
            closes: closing || alone,
        });
    }
    Ok(out)
}

fn unescaped(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// `1001/30000s`, `5s` or `2.5s`.
fn seconds(text: Option<&str>) -> Result<Time, ImportRefusal> {
    let Some(text) = text else {
        return Ok(Time::ZERO);
    };
    let text = text.strip_suffix('s').ok_or(ImportRefusal::Shape)?;
    let number = |t: &str| t.parse::<u64>().map_err(|_| ImportRefusal::Shape);
    if let Some((over, under)) = text.split_once('/') {
        return Time::new(number(over)?, number(under)?);
    }
    if let Some((whole, part)) = text.split_once('.') {
        let part = part.get(..part.len().min(9)).unwrap_or("");
        let under = 10u64.pow(u32::try_from(part.len()).unwrap_or(9));
        let over = number(whole)?
            .checked_mul(under)
            .and_then(|w| w.checked_add(number(part).ok()?))
            .ok_or(ImportRefusal::Shape)?;
        return Time::new(over, under);
    }
    Time::new(number(text)?, 1)
}

/// A format of the file: its id, its width and height, its rate.
type Format = (String, (u32, u32), Option<(u16, u16)>);

fn fcpxml(text: &str) -> Result<List, ImportRefusal> {
    let tags = tags(text)?;
    if !tags.iter().any(|t| t.name == "fcpxml") {
        return Err(ImportRefusal::Unknown);
    }
    let mut left = Vec::new();
    let mut assets: Vec<(String, String, Time)> = Vec::new();
    let mut formats: Vec<Format> = Vec::new();
    for tag in tags.iter().filter(|t| t.opens) {
        let id = tag.word("id").unwrap_or("").to_owned();
        match tag.name {
            "asset" => {
                let name = tag.word("src").map(file_name);
                let name = name
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| tag.word("name").unwrap_or("").to_owned());
                assets.push((id, name, seconds(tag.word("start"))?));
            }
            // From FCPXML 1.9 the file stands in a tag of its own.
            "media-rep" => {
                if let (Some(src), Some(asset)) = (tag.word("src"), assets.last_mut()) {
                    asset.1 = file_name(src);
                }
            }
            "format" => {
                if let Some(frame) = tag.word("frameDuration") {
                    let t = seconds(Some(frame))?;
                    let small = |v| u32::try_from(v).map_err(|_| ImportRefusal::Shape);
                    let side = |name| tag.word(name).and_then(|w| w.parse().ok());
                    let size = side("width").zip(side("height"));
                    formats.push((id, (small(t.under)?, small(t.over)?.max(1)), size));
                }
            }
            _ => {}
        }
    }
    let sequence = tags
        .iter()
        .find(|t| t.opens && t.name == "sequence")
        .ok_or(ImportRefusal::Shape)?;
    let format = sequence.word("format").unwrap_or("");
    let (_, rate, size) = formats
        .iter()
        .find(|(id, ..)| id == format)
        .cloned()
        .ok_or(ImportRefusal::Shape)?;
    let name = tags
        .iter()
        .find(|t| t.opens && t.name == "project")
        .and_then(|t| t.word("name"))
        .unwrap_or("")
        .to_owned();
    // The spine's own children stand one after another; what hangs on one of
    // them is another layer.
    let mut events: Vec<Event> = Vec::new();
    let mut depth = 0usize;
    let mut spine = None;
    let mut inside: Option<(usize, Time, Time)> = None;
    for tag in &tags {
        if tag.opens {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(ImportRefusal::Shape);
            }
            if tag.name == "spine" && spine.is_none() {
                spine = Some(depth);
            } else if spine.is_some_and(|s| depth == s + 1) {
                let lasts = seconds(tag.word("duration"))?;
                let start = seconds(tag.word("start"))?;
                match tag.name {
                    "asset-clip" | "clip" | "video" | "ref-clip" | "sync-clip" => {
                        let asset = tag
                            .word("ref")
                            .and_then(|r| assets.iter().find(|(id, ..)| id == r));
                        let clip = asset.map_or_else(
                            || tag.word("name").unwrap_or("").to_owned(),
                            |(_, name, _)| name.clone(),
                        );
                        let from = match asset {
                            Some((_, _, first)) => start.less(*first).unwrap_or(start),
                            None => start,
                        };
                        events.push(Event {
                            clip: Some(clip),
                            from,
                            lasts,
                            speed: 1_000,
                        });
                        inside = Some((depth, start, lasts));
                    }
                    "gap" => events.push(Event {
                        clip: None,
                        from: Time::ZERO,
                        lasts,
                        speed: 1_000,
                    }),
                    other => left.push(format!("{other} \"{}\"", tag.word("name").unwrap_or(""))),
                }
            } else if let Some((clip, start, lasts)) = inside.filter(|(d, ..)| depth > *d) {
                // `clip` wraps the file it shows in a `video` of its own.
                let own = tag
                    .word("ref")
                    .and_then(|r| assets.iter().find(|(id, ..)| id == r));
                match (tag.name, own, events.last_mut()) {
                    ("video", Some((_, name, first)), Some(event)) if depth == clip + 1 => {
                        event.clip = Some(name.clone());
                        event.from = start.less(*first).unwrap_or(start);
                    }
                    ("timept", ..) => {
                        if tag.word("interp").is_some() {
                            left.push("a speed that changes".into());
                        }
                        let (at, value) = (seconds(tag.word("time"))?, seconds(tag.word("value"))?);
                        if let (Some(event), true) = (events.last_mut(), at.over > 0) {
                            // From the clip's first moment to this one.
                            let _ = lasts;
                            let speed = u128::from(value.over) * u128::from(at.under) * 1_000
                                / (u128::from(value.under) * u128::from(at.over)).max(1);
                            event.speed = u64::try_from(speed)
                                .ok()
                                .filter(|s| (1..=1_000_000).contains(s))
                                .ok_or(ImportRefusal::Shape)?;
                        }
                    }
                    (
                        "asset-clip"
                        | "title"
                        | "filter-video"
                        | "adjust-transform"
                        | "adjust-crop"
                        | "adjust-colorConform",
                        ..,
                    ) => {
                        left.push(format!(
                            "{} \"{}\"",
                            tag.name,
                            tag.word("name").unwrap_or("")
                        ));
                    }
                    _ => {}
                }
            }
        }
        if tag.closes {
            if inside.is_some_and(|(d, ..)| d == depth) {
                inside = None;
            }
            if spine == Some(depth) {
                break;
            }
            depth = depth.checked_sub(1).ok_or(ImportRefusal::Shape)?;
        }
        if events.len() > MAX_EVENTS {
            return Err(ImportRefusal::Shape);
        }
    }
    Ok(List {
        name,
        rate,
        size,
        events,
        left,
    })
}

// ------------------------------------------------------------------------ EDL

fn is_event(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    words.len() >= 8
        && words
            .first()
            .is_some_and(|w| w.bytes().all(|b| b.is_ascii_digit()))
        && words
            .iter()
            .rev()
            .take(4)
            .all(|w| w.split([':', ';']).count() == 4)
}

/// The frame a timecode names at 25, 30 and so on frames a second. Behind a
/// `;` two numbers of every minute but the tenth are left out.
fn timecode(text: &str, base: u64) -> Result<u64, ImportRefusal> {
    let parts: Vec<u64> = text
        .split([':', ';'])
        .map(|p| p.parse().map_err(|_| ImportRefusal::Shape))
        .collect::<Result<_, _>>()?;
    let [h, m, s, f] = *parts.as_slice() else {
        return Err(ImportRefusal::Shape);
    };
    if h > 99 || m > 59 || s > 59 || f >= base {
        return Err(ImportRefusal::Shape);
    }
    let minutes = h * 60 + m;
    let dropped = if text.contains(';') {
        (minutes - minutes / 10) * (base / 15)
    } else {
        0
    };
    ((minutes * 60 + s) * base + f)
        .checked_sub(dropped)
        .ok_or(ImportRefusal::Shape)
}

/// An EDL does not say its rate: it follows from the way it counts and from
/// the highest frame number in it.
fn edl_rate(text: &str) -> ((u32, u32), u64) {
    let codes = || {
        text.lines()
            .filter(|l| is_event(l))
            .flat_map(|l| l.split_whitespace().rev().take(4))
    };
    let highest = codes()
        .filter_map(|c| c.rsplit([':', ';']).next()?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    let drops =
        codes().any(|c| c.contains(';')) || text.lines().any(|l| l.trim() == "FCM: DROP FRAME");
    match (drops, highest) {
        (true, 30..) => ((60_000, 1_001), 60),
        (true, _) => ((30_000, 1_001), 30),
        (false, 0..=23) => ((24, 1), 24),
        (false, 24) => ((25, 1), 25),
        (false, 25..=29) => ((30, 1), 30),
        (false, 30..=49) => ((50, 1), 50),
        (false, _) => ((60, 1), 60),
    }
}

fn edl(text: &str) -> Result<List, ImportRefusal> {
    let (rate, base) = edl_rate(text);
    let time = |frames: u64| Time::new(frames * u64::from(rate.1), u64::from(rate.0));
    let mut left = Vec::new();
    let mut name = String::new();
    let mut events: Vec<Event> = Vec::new();
    let mut end: Option<u64> = None;
    for line in text.lines() {
        if let Some(title) = line.strip_prefix("TITLE:") {
            title.trim().clone_into(&mut name);
        } else if let Some(clip) = line
            .trim_start_matches('*')
            .trim_start()
            .strip_prefix("FROM CLIP NAME:")
            .or_else(|| {
                line.trim_start_matches('*')
                    .trim_start()
                    .strip_prefix("SOURCE FILE:")
            })
        {
            if let Some(event) = events.last_mut().filter(|e| e.clip.is_some()) {
                event.clip = Some(file_name(clip.trim()));
            }
        } else if line.starts_with("M2") {
            // `M2 reel speed timecode`: the speed in frames a second.
            let speed = line.split_whitespace().nth(2);
            let speed = speed.and_then(|s| s.parse::<f64>().ok());
            if let (Some(speed), Some(event)) = (speed, events.last_mut()) {
                #[allow(clippy::cast_precision_loss, reason = "a small number")]
                let own = base as f64;
                event.speed = thousandths(speed / own)?;
            }
        } else if is_event(line) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [a, b, c, d] = *words.last_chunk::<4>().ok_or(ImportRefusal::Shape)?;
            let (reel, track, how) = match *words.as_slice() {
                [_, reel, track, how, ..] => (reel, track, how),
                _ => return Err(ImportRefusal::Shape),
            };
            if !track.contains('V') && track != "B" {
                left.push(format!("sound of \"{reel}\""));
                continue;
            }
            if how != "C" {
                left.push(format!("transition {how} into \"{reel}\""));
            }
            let (from, to) = (timecode(c, base)?, timecode(d, base)?);
            let source = timecode(a, base)?;
            let _ = b;
            let gap = from.saturating_sub(*end.get_or_insert(from));
            if gap > 0 {
                events.push(Event {
                    clip: None,
                    from: Time::ZERO,
                    lasts: time(gap)?,
                    speed: 1_000,
                });
            }
            let lasts = to.checked_sub(from).ok_or(ImportRefusal::Shape)?;
            events.push(Event {
                clip: (reel != "BL").then(|| reel.to_owned()),
                from: time(source)?,
                lasts: time(lasts)?,
                speed: 1_000,
            });
            end = Some(to);
        }
        if events.len() > MAX_EVENTS {
            return Err(ImportRefusal::Shape);
        }
    }
    if events.is_empty() {
        return Err(ImportRefusal::Shape);
    }
    Ok(List {
        name,
        rate,
        size: None,
        events,
        left,
    })
}

// --------------------------------------------------------------------- record

/// A clip of the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The source.
    pub source: Source,
    /// Its picture's size as it is shown.
    pub size: (u16, u16),
    /// Its frames.
    pub frames: u32,
    /// The timecode its camera wrote at its first frame, in frames, when it
    /// is known: an EDL counts from there.
    pub begins: u32,
}

impl List {
    /// The record of the list. `find` looks a file name up in the archive.
    ///
    /// # Errors
    ///
    /// [`ImportRefusal::Missing`] with every clip that was not found.
    pub fn record(
        &self,
        mut find: impl FnMut(&str) -> Option<Known>,
    ) -> Result<Record, ImportRefusal> {
        let mut missing: Vec<String> = Vec::new();
        let mut found: Vec<Option<Known>> = Vec::new();
        for event in &self.events {
            let known = event.clip.as_deref().and_then(|name| {
                let known = find(name);
                if known.is_none() && !missing.iter().any(|m| m == name) {
                    missing.push(name.to_owned());
                }
                known
            });
            found.push(known);
        }
        if !missing.is_empty() {
            return Err(ImportRefusal::Missing(missing));
        }
        let size = self
            .size
            .or_else(|| found.iter().flatten().next().map(|k| k.size))
            .ok_or(ImportRefusal::Shape)?;
        let mut record: Vec<(Clip, u32, u64)> = Vec::new();
        for (event, known) in self.events.iter().zip(found) {
            let count = event.lasts.frame(self.rate)?;
            let Some(known) = known else {
                // A gap: the canvas stays black.
                record.push((black(size, count), 0, 1_000));
                continue;
            };
            let first = event.from.frame(known.source.rate)?;
            let first = first.checked_sub(known.begins).unwrap_or(first);
            if first >= known.frames {
                return Err(ImportRefusal::Shape);
            }
            let clip = Clip {
                size: known.size,
                source: known.source,
                first,
                count,
                turn: 0,
                colour: PLAIN,
                look: 0,
            };
            record.push((clip, known.frames, event.speed));
        }
        let editor = Editor {
            size,
            rate: self.rate,
            clips: record.iter().map(|(clip, ..)| clip.clone()).collect(),
            letters: Vec::new(),
            looks: Vec::new(),
            light: None,
            score: None,
            sounds: Vec::new(),
        };
        let mut out = editor.record().map_err(ImportRefusal::Edit)?;
        retime(&mut out, &record, self.rate);
        Record::decode(&out.encode()).map_err(ImportRefusal::Edit)
    }
}

/// A black picture of the canvas's size, brought along as a stamp.
fn black(size: (u16, u16), count: u32) -> Clip {
    let picture = crate::Picture::black(2, 2);
    let body = crate::record::stamp(&picture, &[255; 4]);
    Clip {
        source: Source {
            content_id: crate::record::content_id(&body),
            name: "black".into(),
            place: crate::record::Place::Here,
            rate: (0, 1),
            body,
        },
        size,
        first: 0,
        count,
        turn: 0,
        colour: PLAIN,
        look: 0,
    }
}

/// Names the frame each row shows when a clip has another rate than the
/// edit, or another speed; a clip that ends too early stands on its last
/// frame.
fn retime(record: &mut Record, clips: &[(Clip, u32, u64)], rate: (u32, u32)) {
    let mut rows = record.timeline.rows.iter_mut();
    for (clip, frames, speed) in clips {
        let own = clip.source.rate;
        for (n, row) in (0..clip.count).zip(rows.by_ref()) {
            if own.0 == 0 {
                continue;
            }
            let over = u128::from(n) * u128::from(rate.1) * u128::from(own.0) * u128::from(*speed);
            let under = u128::from(rate.0) * u128::from(own.1) * 1_000;
            let step = u32::try_from(over / under.max(1)).unwrap_or(u32::MAX);
            row.at = clip
                .first
                .saturating_add(step)
                .min(frames.saturating_sub(1));
        }
    }
    let timeline = &mut record.timeline;
    for (i, used) in (0u32..).zip(&mut timeline.sources) {
        let shown = || timeline.rows.iter().filter(|r| r.source == i).map(|r| r.at);
        used.first = shown().min().unwrap_or(0);
        used.count = shown().max().unwrap_or(0) + 1 - used.first;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Place;

    fn known(name: &str) -> Option<Known> {
        let n = match name {
            "one.mov" => 1u8,
            "two two.mp4" => 2,
            _ => return None,
        };
        Some(Known {
            source: Source {
                content_id: [n; 32],
                name: name.into(),
                place: Place::Own([n; 16]),
                rate: (25, 1),
                body: Vec::new(),
            },
            size: (640, 360),
            frames: 1_000,
            begins: 0,
        })
    }

    const OTIO: &str = r#"{"OTIO_SCHEMA":"Timeline.1","name":"trip","tracks":{"OTIO_SCHEMA":"Stack.1",
      "children":[{"OTIO_SCHEMA":"Track.1","kind":"Video","name":"V1","children":[
        {"OTIO_SCHEMA":"Clip.2","name":"a","effects":[],
         "source_range":{"start_time":{"value":100,"rate":25},"duration":{"value":50,"rate":25}},
         "active_media_reference_key":"DEFAULT_MEDIA",
         "media_references":{"DEFAULT_MEDIA":{"OTIO_SCHEMA":"ExternalReference.1",
           "target_url":"file:///Users/x/one.mov",
           "available_range":{"start_time":{"value":0,"rate":25},"duration":{"value":1000,"rate":25}}}}},
        {"OTIO_SCHEMA":"Gap.1","source_range":{"start_time":{"value":0,"rate":25},"duration":{"value":10,"rate":25}}},
        {"OTIO_SCHEMA":"Clip.1","name":"b","source_range":{"start_time":{"value":0,"rate":25},"duration":{"value":25,"rate":25}},
         "effects":[{"OTIO_SCHEMA":"LinearTimeWarp.1","time_scalar":2.0},{"OTIO_SCHEMA":"Effect.1","name":"glow"}],
         "media_reference":{"OTIO_SCHEMA":"ExternalReference.1","target_url":"file:///C:/v/two%20two.mp4"}}]},
       {"OTIO_SCHEMA":"Track.1","kind":"Audio","name":"A1","children":[]}]}}"#;

    const FCPXML: &str = r#"<?xml version="1.0"?><!DOCTYPE fcpxml><fcpxml version="1.10"><resources>
      <format id="r1" frameDuration="1/25s" width="640" height="360"/>
      <asset id="r2" name="one" start="3600s"><media-rep kind="original-media" src="file:///x/one.mov"/></asset>
      <asset id="r3" name="two" src="file:///x/two%20two.mp4" start="0s"/></resources>
      <library><event><project name="trip"><sequence format="r1"><spine>
      <asset-clip ref="r2" offset="0s" name="one" start="3604s" duration="2s"><title name="Hi"/></asset-clip>
      <gap duration="10/25s"/>
      <asset-clip ref="r3" offset="60/25s" name="two" duration="1s">
        <timeMap><timept time="0s" value="0s"/><timept time="1s" value="2s"/></timeMap></asset-clip>
      </spine></sequence></project></event></library></fcpxml>"#;

    const EDL: &str = "TITLE: trip\nFCM: NON-DROP FRAME\n\
        001  AX V C 00:00:04:00 00:00:06:00 01:00:00:00 01:00:02:00\n* FROM CLIP NAME: one.mov\n\
        002  AX V C 00:00:00:00 00:00:02:00 01:00:02:10 01:00:03:10\nM2 AX 050.0 00:00:00:00\n\
        * FROM CLIP NAME: two two.mp4\n\
        003  AX A C 00:00:00:24 00:00:02:00 01:00:02:10 01:00:03:10\n";

    #[test]
    fn an_edit_list_becomes_a_record() {
        for (text, left) in [(OTIO, 2), (FCPXML, 1), (EDL, 1)] {
            let list = read(text.as_bytes()).unwrap();
            assert_eq!((list.name.as_str(), list.rate), ("trip", (25, 1)));
            assert_eq!(list.left.len(), left, "{:?}", list.left);
            let record = list.record(known).unwrap();
            let t = &record.timeline;
            assert_eq!((t.w, t.h, t.frames), (640, 360, 85));
            let at = |n: usize| {
                let row = t.rows[n];
                (record.sources[row.source as usize].name.as_str(), row.at)
            };
            assert_eq!(at(0), ("one.mov", 100));
            assert_eq!(at(49), ("one.mov", 149));
            assert_eq!(at(50), ("black", 0));
            assert_eq!(at(60), ("two two.mp4", 0));
            assert_eq!(at(84), ("two two.mp4", 48), "twice as fast");
            assert!(record.encode().len() < 16 * 1_024 * 4);
        }
    }

    #[test]
    fn a_missing_clip_is_named() {
        let list = read(OTIO.as_bytes()).unwrap();
        let answer = list.record(|name| known(name).filter(|_| name == "one.mov"));
        assert_eq!(
            answer,
            Err(ImportRefusal::Missing(vec!["two two.mp4".into()]))
        );
    }

    #[test]
    fn an_encrypted_project_is_left_alone() {
        let mut x = 7u32;
        let noise: Vec<u8> = (0..8_192)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 11) as u8
            })
            .collect();
        assert_eq!(read(&noise), Err(ImportRefusal::Locked));
        let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let base64: Vec<u8> = noise.iter().map(|b| digits[usize::from(b % 64)]).collect();
        assert_eq!(read(&base64), Err(ImportRefusal::Locked));
        assert_eq!(read(b"dear friend"), Err(ImportRefusal::Unknown));
        assert_eq!(read(b"{\"draft\": 1}"), Err(ImportRefusal::Unknown));
    }

    #[test]
    fn a_broken_list_is_refused_and_never_panics() {
        for text in [OTIO, FCPXML, EDL] {
            for n in 0..text.len() {
                if let Ok(list) = read(&text.as_bytes()[..n]) {
                    let _ = list.record(known);
                }
                let mut bytes = text.as_bytes().to_vec();
                bytes[n] ^= 3;
                if let Ok(list) = read(&bytes) {
                    let _ = list.record(known);
                }
            }
        }
        // 29.97 counts 1 798 frames in its first minute.
        assert_eq!(timecode("00:01:00;02", 30), Ok(1_800));
        assert_eq!(timecode("00:10:00;00", 30), Ok(17_982));
    }
}
