//! An edit as B.U.D. keeps it: a list of places in its sources.
//!
//! A record holds the timeline, the light, the sound and, for every source,
//! what the person calls it and where it lies. No frame of a source is in
//! it. What is written over a picture, lettering or a sticker, is a small
//! picture with opacity and a source as any other: the record brings those
//! along, for they are nowhere else.
//!
//! When the edit is handed to somebody its record is packed: every source
//! travels inside, so that it opens with nothing beside it.

use crate::light::Light;
use crate::sound::{Score, Voice};
use crate::{Frame, Layer, Look, Picture, Refusal, Row, Timeline, Used, MAX_FRAMES, MAX_LAYERS};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"BED1";
/// The media type of a record.
pub const EDIT_KIND: &str = "application/vnd.budlum.edit";
/// The longest name of a source.
const LONGEST_NAME: usize = 1_024;

/// Where a source lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A version of a file of the person's own.
    Own([u8; 16]),
    /// An open object.
    Open([u8; 32]),
    /// In the record itself: lettering, a sticker, or a source of an edit
    /// that was packed.
    Here,
}

/// A source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The digest of its content.
    pub content_id: [u8; 32],
    /// What the person calls it.
    pub name: String,
    /// Where it lies.
    pub place: Place,
    /// Its frames a second, as a fraction; 0 of 1 for a still picture.
    pub rate: (u32, u32),
    /// Its bytes, when it lies here.
    pub body: Vec<u8>,
}

/// An edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// What is drawn.
    pub timeline: Timeline,
    /// The light over it.
    pub light: Option<Light>,
    /// What is heard; without it each clip brings its own sound.
    pub score: Option<Score>,
    /// The sources, in the order of the timeline's, then those only heard.
    pub sources: Vec<Source>,
}

/// The digest a source is known by.
#[must_use]
pub fn content_id(content: &[u8]) -> [u8; 32] {
    Sha256::digest(content).into()
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_le_bytes());
    out.extend(bytes);
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Refusal::Shape)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        let (head, rest) = self.0.split_first_chunk().ok_or(Refusal::Shape)?;
        self.0 = rest;
        Ok(*head)
    }

    fn part(&mut self) -> Result<&'a [u8], Refusal> {
        let len = u64::from_le_bytes(self.array()?);
        self.take(usize::try_from(len).map_err(|_| Refusal::Shape)?)
    }
}

impl Record {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put(&mut out, &self.timeline.encode());
        put(
            &mut out,
            &self.light.as_ref().map(Light::encode).unwrap_or_default(),
        );
        put(
            &mut out,
            &self.score.as_ref().map(Score::encode).unwrap_or_default(),
        );
        out.extend((self.sources.len() as u32).to_le_bytes());
        for source in &self.sources {
            out.extend(source.content_id);
            put(&mut out, source.name.as_bytes());
            out.extend(source.rate.0.to_le_bytes());
            out.extend(source.rate.1.to_le_bytes());
            match &source.place {
                Place::Own(id) => {
                    out.push(0);
                    out.extend(id);
                }
                Place::Open(object) => {
                    out.push(1);
                    out.extend(object);
                }
                Place::Here => {
                    out.push(2);
                    put(&mut out, &source.body);
                }
            }
        }
        out
    }

    /// Reads a record. A body that is not the one its source names is
    /// refused here, before anything is drawn from it.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut b = Bytes(bytes);
        if &b.array::<4>()? != MAGIC {
            return Err(Refusal::Shape);
        }
        let timeline = Timeline::decode(b.part()?)?;
        let light = match b.part()? {
            [] => None,
            light => Some(Light::decode(light)?),
        };
        let score = match b.part()? {
            [] => None,
            score => Some(Score::decode(score)?),
        };
        let n = u32::from_le_bytes(b.array()?);
        let mut sources = Vec::new();
        for _ in 0..n {
            let content_id = b.array()?;
            let name = b.part()?;
            if name.len() > LONGEST_NAME {
                return Err(Refusal::Bounds);
            }
            let name = String::from_utf8(name.to_vec()).map_err(|_| Refusal::Shape)?;
            let rate = (
                u32::from_le_bytes(b.array()?),
                u32::from_le_bytes(b.array()?),
            );
            let mut body = Vec::new();
            let place = match b.array()? {
                [0] => Place::Own(b.array()?),
                [1] => Place::Open(b.array()?),
                [2] => {
                    body = b.part()?.to_vec();
                    if self::content_id(&body) != content_id {
                        return Err(Refusal::Source);
                    }
                    Place::Here
                }
                _ => return Err(Refusal::Shape),
            };
            if rate.1 == 0 {
                return Err(Refusal::Bounds);
            }
            sources.push(Source {
                content_id,
                name,
                place,
                rate,
                body,
            });
        }
        let record = Self {
            timeline,
            light,
            score,
            sources,
        };
        if !b.0.is_empty() {
            return Err(Refusal::Shape);
        }
        record.check()?;
        Ok(record)
    }

    /// Every source of the timeline and of the score is listed.
    fn check(&self) -> Result<(), Refusal> {
        let drawn = &self.timeline.sources;
        let same = self
            .sources
            .iter()
            .zip(drawn)
            .all(|(s, used)| s.content_id == used.content_id);
        let heard = self.score.iter().flat_map(|s| &s.voices).all(|voice| {
            self.sources
                .iter()
                .any(|s| s.content_id == voice.content_id)
        });
        if self.sources.len() < drawn.len() || !same || !heard {
            return Err(Refusal::Source);
        }
        Ok(())
    }

    /// The record with every source inside, for somebody who has none of
    /// them. `fetch` brings the content of a source.
    ///
    /// # Errors
    ///
    /// [`Refusal::Source`] when a content did not come or is another.
    pub fn packed(
        &self,
        mut fetch: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Self, Refusal> {
        let mut out = self.clone();
        for source in &mut out.sources {
            if source.place != Place::Here {
                source.body = fetch(source).ok_or(Refusal::Source)?;
                if content_id(&source.body) != source.content_id {
                    return Err(Refusal::Source);
                }
                source.place = Place::Here;
            }
        }
        Ok(out)
    }

    /// Whether it opens with nothing beside it.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.sources.iter().all(|s| s.place == Place::Here)
    }

    /// Draws a frame with its light. `fetch` gives a frame of a source.
    ///
    /// # Errors
    ///
    /// [`Refusal::Source`] when a frame did not come.
    pub fn draw<'a>(
        &self,
        frame: u32,
        fetch: impl Fn(&Source, u32) -> Option<Frame<'a>>,
    ) -> Result<Option<Picture>, Refusal> {
        let picture = self
            .timeline
            .render(frame, |s, at| fetch(self.sources.get(s as usize)?, at))?;
        Ok(picture.map(|mut p| {
            if let Some(light) = &self.light {
                light.shine(&mut p, frame);
            }
            p
        }))
    }

    /// The stretches of an edit that only cuts and joins: source, first
    /// frame and count. `None` when a picture was touched, or the sound is
    /// not the clips' own: such an edit has no file that is its sources'
    /// bytes.
    #[must_use]
    pub fn cuts(&self) -> Option<Vec<(usize, u32, u32)>> {
        if self.light.is_some() || self.score.is_some() {
            return None;
        }
        let t = &self.timeline;
        let untouched = Layer::whole(t.w.into(), t.h.into(), STRAIGHT);
        let mut out: Vec<(usize, u32, u32)> = Vec::new();
        for (n, row) in (0u32..).zip(&t.rows) {
            if row.frame != n || row.layer != untouched || row.look != 0 {
                return None;
            }
            let source = row.source as usize;
            match out.last_mut() {
                Some((s, first, count))
                    if *s == source && first.checked_add(*count) == Some(row.at) =>
                {
                    *count += 1;
                }
                _ => out.push((source, row.at, 1)),
            }
        }
        (t.rows.len() == t.frames as usize && !out.is_empty()).then_some(out)
    }

    /// Which second of the edit came from which second of which source,
    /// drawn and heard.
    #[must_use]
    pub fn lineage(&self) -> Vec<Span> {
        let mut out: Vec<Span> = Vec::new();
        // The stretch each layer is in: a source goes on when its next frame
        // follows the last one.
        let mut open: Vec<(u32, Span)> = Vec::new();
        let rate = self.timeline.rate;
        for row in &self.timeline.rows {
            let Some(source) = self.sources.get(row.source as usize) else {
                continue;
            };
            let from = ms(row.frame.into(), rate);
            let to = ms(u64::from(row.frame) + 1, rate);
            let still = source.rate.0 == 0;
            let at = |n: u64| if still { 0 } else { ms(n, source.rate) };
            let (first, last) = (at(row.at.into()), at(u64::from(row.at) + 1));
            let goes_on = open.iter().position(|(frame, span)| {
                *frame + 1 == row.frame
                    && span.source == row.source as usize
                    && (still || (first >= span.source_from && first <= span.source_to + SLACK_MS))
            });
            if let Some((frame, span)) = goes_on.and_then(|i| open.get_mut(i)) {
                *frame = row.frame;
                span.to = to;
                span.source_to = span.source_to.max(last);
            } else {
                open.push((
                    row.frame,
                    Span {
                        from,
                        to,
                        source: row.source as usize,
                        source_from: first,
                        source_to: last,
                        heard: false,
                    },
                ));
            }
            if open.len() > 2 * MAX_LAYERS {
                let frame = row.frame;
                let (done, still) = open.into_iter().partition(|(f, _)| *f + 1 < frame);
                open = still;
                out.extend(done.into_iter().map(|(_, s): (u32, Span)| s));
            }
        }
        out.extend(open.into_iter().map(|(_, s)| s));
        for voice in self.score.iter().flat_map(|s| &s.voices) {
            out.extend(self.heard(voice));
        }
        out.sort_by_key(|s| (s.from, s.heard, s.source));
        out
    }

    fn heard(&self, voice: &Voice) -> Option<Span> {
        let source = self
            .sources
            .iter()
            .position(|s| s.content_id == voice.content_id)?;
        let first = u64::from(voice.gains.first()?.0) * crate::sound::STEP;
        let last: u64 = voice.gains.iter().map(|(n, _)| u64::from(*n)).sum();
        let last = (last * crate::sound::STEP).min(self.score.as_ref()?.samples);
        let at = |t: u64| u64::try_from(t as i64 + voice.shift).unwrap_or(0) / 48;
        Some(Span {
            from: first / 48,
            to: last / 48,
            source,
            source_from: at(first),
            source_to: at(last),
            heard: true,
        })
    }
}

/// Two frames of a source this near each other are one stretch: a clip whose
/// rate is not the edit's skips frames.
const SLACK_MS: u64 = 100;

/// A place on the canvas is the same place in the source.
const STRAIGHT: [i32; 6] = [1 << 16, 0, 0, 0, 1 << 16, 0];

fn ms(frame: u64, rate: (u32, u32)) -> u64 {
    frame * 1_000 * u64::from(rate.1) / u64::from(rate.0.max(1))
}

/// A stretch of an edit and where it came from, in milliseconds.
///
/// Convenience: what `Record::lineage` lists; `crates/bud-home/src/acts.rs`
/// shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Where it begins in the edit.
    pub from: u64,
    /// Where it ends there.
    pub to: u64,
    /// Its place in [`Record::sources`].
    pub source: usize,
    /// Where it begins in the source.
    pub source_from: u64,
    /// Where it ends there.
    pub source_to: u64,
    /// Whether it is only heard.
    pub heard: bool,
}

/// A clip as an editor knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clip {
    /// The source.
    pub source: Source,
    /// Its size.
    pub size: (u16, u16),
    /// Its first frame in the edit.
    pub first: u32,
    /// Its frames in the edit.
    pub count: u32,
    /// Quarter turns to the right.
    pub turn: u8,
    /// Its light and colour, [`crate::PLAIN`] for its own.
    pub colour: [i32; 12],
    /// 0 for none, else the place in [`Editor::looks`] plus one.
    pub look: u32,
}

/// Lettering or a sticker over the edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Letter {
    /// Its small picture.
    pub source: Source,
    /// The picture's size.
    pub size: (u16, u16),
    /// Its corner on the canvas.
    pub at: (u16, u16),
    /// The first frame of the edit it is seen in.
    pub first: u32,
    /// The frames it is seen for.
    pub count: u32,
}

/// What an app's editing screen writes down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Editor {
    /// The canvas.
    pub size: (u16, u16),
    /// Its frames a second, as a fraction.
    pub rate: (u32, u32),
    /// The clips, one after another.
    pub clips: Vec<Clip>,
    /// What lies over them.
    pub letters: Vec<Letter>,
    /// The tables the clips' looks name.
    pub looks: Vec<Look>,
    /// The light over it.
    pub light: Option<Light>,
    /// Its sound, when it is not the clips' own.
    pub score: Option<Score>,
    /// Sources only heard.
    pub sounds: Vec<Source>,
}

fn listed(sources: &mut Vec<Source>, used: &mut Vec<Used>, source: &Source, at: (u32, u32)) -> u32 {
    let (first, count) = at;
    let n = used
        .iter()
        .position(|u| u.content_id == source.content_id)
        .unwrap_or_else(|| {
            sources.push(source.clone());
            used.push(Used {
                content_id: source.content_id,
                first,
                count,
            });
            used.len() - 1
        });
    if let Some(u) = used.get_mut(n) {
        let end = (u.first.saturating_add(u.count)).max(first.saturating_add(count));
        u.first = u.first.min(first);
        u.count = end - u.first;
    }
    n as u32
}

/// The map that shows a clip whole on the canvas, turned, in its middle.
fn fit(canvas: (u16, u16), clip: (u16, u16), turn: u8) -> ([i32; 6], [u16; 4]) {
    let (cw, ch) = (i64::from(canvas.0), i64::from(canvas.1));
    let (sw, sh) = (i64::from(clip.0.max(1)), i64::from(clip.1.max(1)));
    let (tw, th) = if turn.is_multiple_of(2) {
        (sw, sh)
    } else {
        (sh, sw)
    };
    // The step in the source for one place on the canvas, Q16.
    let step = ((tw << 16) / cw.max(1)).max((th << 16) / ch.max(1)).max(1);
    let (w, h) = (((tw << 16) / step).min(cw), ((th << 16) / step).min(ch));
    let (x0, y0) = ((cw - w) / 2, (ch - h) / 2);
    let (px, py) = (x0 * step, y0 * step);
    let (lx, ly) = ((sw - 1) << 16, (sh - 1) << 16);
    let map = match turn % 4 {
        0 => [step, 0, -px, 0, step, -py],
        1 => [0, step, -py, -step, 0, ly + px],
        2 => [-step, 0, lx + px, 0, -step, ly + py],
        _ => [0, -step, lx + py, step, 0, -px],
    };
    let rect = [x0, y0, x0 + w, y0 + h];
    (
        map.map(|v| i32::try_from(v).unwrap_or(0)),
        rect.map(|v| u16::try_from(v).unwrap_or(0)),
    )
}

impl Editor {
    /// The record of the edit.
    ///
    /// # Errors
    ///
    /// [`Refusal::Bounds`] for an edit KZC1 cannot say, [`Refusal::Source`]
    /// for one whose sound names a source that is not there.
    pub fn record(&self) -> Result<Record, Refusal> {
        let mut sources = Vec::new();
        let mut used = Vec::new();
        let mut rows = Vec::new();
        let mut frame = 0u32;
        for clip in &self.clips {
            let still = clip.source.rate.0 == 0;
            let first = if still { 0 } else { clip.first };
            let span = (first, if still { 1 } else { clip.count });
            let source = listed(&mut sources, &mut used, &clip.source, span);
            let (map, rect) = fit(self.size, clip.size, clip.turn);
            for n in 0..clip.count {
                rows.push(Row {
                    frame: frame.checked_add(n).ok_or(Refusal::Bounds)?,
                    source,
                    at: if still { 0 } else { first + n },
                    look: clip.look,
                    layer: Layer {
                        rect,
                        colour: clip.colour,
                        ..Layer::whole(self.size.0.into(), self.size.1.into(), map)
                    },
                });
            }
            frame = frame.checked_add(clip.count).ok_or(Refusal::Bounds)?;
            if frame > MAX_FRAMES {
                return Err(Refusal::Bounds);
            }
        }
        for letter in &self.letters {
            let source = listed(&mut sources, &mut used, &letter.source, (0, 1));
            let (x, y) = letter.at;
            let map = [
                1 << 16,
                0,
                -(i32::from(x) << 16),
                0,
                1 << 16,
                -(i32::from(y) << 16),
            ];
            let layer = Layer {
                border: crate::CLEAR,
                rect: [
                    x,
                    y,
                    x.saturating_add(letter.size.0).min(self.size.0),
                    y.saturating_add(letter.size.1).min(self.size.1),
                ],
                ..Layer::whole(self.size.0.into(), self.size.1.into(), map)
            };
            let end = letter.first.saturating_add(letter.count).min(frame);
            rows.extend((letter.first..end).map(|frame| Row {
                frame,
                source,
                at: 0,
                look: 0,
                layer,
            }));
        }
        // Lettering was put behind the clips: a stable order by frame lays
        // it over them.
        rows.sort_by_key(|r| r.frame);
        for sound in &self.sounds {
            if !sources.iter().any(|s| s.content_id == sound.content_id) {
                sources.push(sound.clone());
            }
        }
        let record = Record {
            timeline: Timeline {
                w: self.size.0,
                h: self.size.1,
                rate: self.rate,
                frames: frame,
                sources: used,
                looks: self.looks.clone(),
                rows,
            },
            light: self.light.clone(),
            score: self.score.clone(),
            sources,
        };
        // Whatever it takes, it reads back: the bounds are checked once.
        Record::decode(&record.encode())
    }
}

/// A small picture with opacity, as lettering and stickers are kept:
/// `BST1`, its size, then the 10-bit samples and one byte of opacity for
/// every luma sample.
#[must_use]
pub fn stamp(picture: &Picture, opacity: &[u8]) -> Vec<u8> {
    let mut out = b"BST1".to_vec();
    out.extend((picture.w as u16).to_le_bytes());
    out.extend((picture.h as u16).to_le_bytes());
    out.extend(picture.p.iter().flatten().flat_map(|s| s.to_le_bytes()));
    out.extend(opacity);
    out
}

/// Reads what [`stamp`] wrote.
///
/// # Errors
///
/// [`Refusal::Shape`].
///
/// Convenience: `fuzz/fuzz_targets/bud_edit_record_decode.rs` reads with it.
pub fn read_stamp(bytes: &[u8]) -> Result<(Picture, Vec<u8>), Refusal> {
    let mut b = Bytes(bytes);
    if &b.array::<4>()? != b"BST1" {
        return Err(Refusal::Shape);
    }
    let w = usize::from(u16::from_le_bytes(b.array()?));
    let h = usize::from(u16::from_le_bytes(b.array()?));
    if w == 0 || h == 0 || w > crate::MAX_SIDE.into() || h > crate::MAX_SIDE.into() {
        return Err(Refusal::Bounds);
    }
    let chroma = w.div_ceil(2) * h.div_ceil(2);
    let mut plane = |n: usize| -> Result<Vec<u16>, Refusal> {
        let samples: Vec<u16> = b
            .take(2 * n)?
            .chunks_exact(2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .collect();
        if samples.iter().any(|s| *s > 1_023) {
            return Err(Refusal::Bounds);
        }
        Ok(samples)
    };
    let p = [plane(w * h)?, plane(chroma)?, plane(chroma)?];
    let opacity = b.take(w * h)?.to_vec();
    if !b.0.is_empty() {
        return Err(Refusal::Shape);
    }
    Ok((Picture { w, h, p }, opacity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{picture_hash, PLAIN};

    fn picture(seed: u16, w: usize, h: usize) -> Picture {
        let plane = |n: usize, by: u16| {
            (0..n)
                .map(|i| (i as u16).wrapping_mul(by).wrapping_add(seed) % 900 + 60)
                .collect()
        };
        let c = w.div_ceil(2) * h.div_ceil(2);
        Picture {
            w,
            h,
            p: [plane(w * h, 7), plane(c, 3), plane(c, 5)],
        }
    }

    fn source(n: u8, place: Place) -> Source {
        Source {
            content_id: content_id(&[n; 100]),
            name: format!("clip {n}.mov"),
            place,
            rate: (30, 1),
            body: Vec::new(),
        }
    }

    fn clip(n: u8, first: u32, count: u32) -> Clip {
        Clip {
            source: source(n, Place::Own([n; 16])),
            size: (32, 18),
            first,
            count,
            turn: 0,
            colour: PLAIN,
            look: 0,
        }
    }

    fn editor(clips: Vec<Clip>) -> Editor {
        Editor {
            size: (32, 18),
            rate: (30, 1),
            clips,
            letters: Vec::new(),
            looks: Vec::new(),
            light: None,
            score: None,
            sounds: Vec::new(),
        }
    }

    /// A minute of a film in four pieces, with a title over the start.
    fn edit() -> Editor {
        let mut e = editor(vec![
            clip(1, 300, 450),
            clip(2, 0, 450),
            clip(1, 900, 450),
            clip(3, 60, 450),
        ]);
        e.clips[1].turn = 1;
        e.clips[2].colour[0] = 5_000;
        let letters = picture(1, 8, 4);
        let body = stamp(&letters, &[200; 32]);
        e.letters.push(Letter {
            source: Source {
                content_id: content_id(&body),
                name: "title".into(),
                place: Place::Here,
                rate: (0, 1),
                body,
            },
            size: (8, 4),
            at: (4, 2),
            first: 0,
            count: 90,
        });
        e
    }

    #[test]
    fn an_edit_made_in_the_app_stores_no_picture() {
        let record = edit().record().unwrap();
        assert_eq!(record.timeline.frames, 1_800);
        assert_eq!(Record::decode(&record.encode()), Ok(record.clone()));
        // Nothing of a clip is in it, and what a minute takes is counted in
        // the numbers of its rows, which are the same from row to row: fewer
        // than four of its bytes a picture say something the byte before them
        // did not. One picture of these clips is 1 728 bytes.
        for s in record.sources.iter().filter(|s| s.name != "title") {
            assert!(s.body.is_empty());
        }
        let bytes = record.encode();
        let mut changes = 1;
        for pair in bytes.windows(2) {
            changes += usize::from(pair[0] != pair[1]);
        }
        assert!(changes < 4 * 1_800, "{changes} of {}", bytes.len());
    }

    #[test]
    fn an_edit_made_in_the_app_can_be_undone_years_later() {
        // The sources lie where they lay, named one by one: what the person
        // did is undone by looking at them.
        let bytes = edit().record().unwrap().encode();
        let record = Record::decode(&bytes).unwrap();
        let names: Vec<&str> = record.sources.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["clip 1.mov", "clip 2.mov", "clip 3.mov", "title"]);
        assert_eq!(record.sources[0].place, Place::Own([1; 16]));
        // A frame that nothing touches is the source's own frame.
        let frames: Vec<Picture> = (0..4).map(|n| picture(n * 31, 32, 18)).collect();
        let draw = |frame: u32| {
            record
                .draw(frame, |s, _| {
                    let n = usize::from(s.name.as_bytes().get(5).map_or(0, |b| b - b'0'));
                    frames.get(n).map(|picture| Frame {
                        picture,
                        stamp: None,
                    })
                })
                .unwrap()
                .unwrap()
        };
        assert_eq!(picture_hash(&draw(200)), picture_hash(&frames[1]));
        assert_ne!(picture_hash(&draw(1_000)), picture_hash(&frames[1]));
        assert_eq!(picture_hash(&draw(1_500)), picture_hash(&frames[3]));
    }

    #[test]
    fn a_turned_clip_stands_on_its_side() {
        let mut e = editor(vec![clip(1, 0, 1)]);
        e.size = (18, 32);
        e.clips[0].turn = 1;
        let record = e.record().unwrap();
        let from = picture(9, 32, 18);
        let out = record
            .draw(0, |_, _| {
                Some(Frame {
                    picture: &from,
                    stamp: None,
                })
            })
            .unwrap()
            .unwrap();
        for y in 0..32 {
            for x in 0..18 {
                assert_eq!(out.p[0][y * 18 + x], from.p[0][(17 - x) * 32 + y]);
            }
        }
    }

    #[test]
    fn only_a_cut_is_a_file_of_its_sources_bytes() {
        let plain = editor(vec![clip(1, 30, 60), clip(1, 90, 10), clip(2, 0, 30)]);
        let record = plain.record().unwrap();
        assert_eq!(record.cuts(), Some(vec![(0, 30, 70), (1, 0, 30)]));
        assert_eq!(edit().record().unwrap().cuts(), None);
        let mut quiet = plain;
        quiet.score = Some(Score {
            samples: 0,
            voices: Vec::new(),
        });
        assert_eq!(quiet.record().unwrap().cuts(), None);
    }

    #[test]
    fn a_moved_edit_opens_with_nothing_but_its_own_nft() {
        let record = edit().record().unwrap();
        assert!(!record.is_whole());
        let bring = |s: &Source| {
            (1..4u8)
                .map(|n| vec![n; 100])
                .find(|c| content_id(c) == s.content_id)
        };
        let packed = record.packed(bring).unwrap();
        assert!(packed.is_whole());
        let bytes = packed.encode();
        let read = Record::decode(&bytes).unwrap();
        assert_eq!(read.sources[1].body, [2; 100]);
        assert_eq!(read.timeline, record.timeline);
        assert_eq!(record.packed(|_| None), Err(Refusal::Source));
        assert_eq!(
            record.packed(|_| Some(vec![9; 100])),
            Err(Refusal::Source),
            "another content is no source"
        );
        // A body that was changed on the way is refused.
        let at = bytes.windows(100).position(|w| w == [2; 100]).unwrap();
        let mut changed = bytes;
        changed[at] ^= 1;
        assert_eq!(Record::decode(&changed), Err(Refusal::Source));
    }

    #[test]
    fn an_edit_shows_its_sources_and_their_seconds() {
        let mut e = edit();
        e.score = Some(Score {
            samples: 48_000 * 60,
            voices: vec![Voice {
                content_id: content_id(b"song"),
                shift: 48_000 * 10,
                gains: vec![(50, 512), (100, 512)],
            }],
        });
        e.sounds.push(Source {
            content_id: content_id(b"song"),
            name: "song.flac".into(),
            place: Place::Open([7; 32]),
            rate: (0, 1),
            body: Vec::new(),
        });
        let record = e.record().unwrap();
        let spans: Vec<(u64, u64, &str, u64, u64, bool)> = record
            .lineage()
            .into_iter()
            .map(|s| {
                let name = record.sources[s.source].name.as_str();
                (s.from, s.to, name, s.source_from, s.source_to, s.heard)
            })
            .collect();
        assert_eq!(
            spans,
            [
                (0, 15_000, "clip 1.mov", 10_000, 25_000, false),
                (0, 3_000, "title", 0, 0, false),
                (1_000, 3_000, "song.flac", 11_000, 13_000, true),
                (15_000, 30_000, "clip 2.mov", 0, 15_000, false),
                (30_000, 45_000, "clip 1.mov", 30_000, 45_000, false),
                (45_000, 60_000, "clip 3.mov", 2_000, 17_000, false),
            ]
        );
    }

    #[test]
    fn a_broken_record_is_refused_and_never_panics() {
        let mut e = editor(vec![clip(1, 0, 2)]);
        e.letters = edit().letters;
        e.letters[0].count = 1;
        let bytes = e.record().unwrap().encode();
        for n in 0..bytes.len() {
            assert!(Record::decode(&bytes[..n]).is_err());
        }
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1;
            if let Ok(r) = Record::decode(&b) {
                assert_eq!(r.encode(), b);
                let _ = (r.cuts(), r.lineage());
            }
        }
        let letters = stamp(&picture(1, 5, 3), &[9; 15]);
        let (p, o) = read_stamp(&letters).unwrap();
        assert_eq!((p, o), (picture(1, 5, 3), vec![9; 15]));
        assert!(read_stamp(&letters[1..]).is_err());
    }
}
