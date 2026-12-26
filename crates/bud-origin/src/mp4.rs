//! An edit that only cuts and joins, as a file: the packets of its sources
//! are copied as they are.
//!
//! A cut begins between two key frames as often as on one. The file then
//! begins at the key frame before it and an edit list, which every player
//! follows, shows it from the frame that was asked for.

use std::ops::Range;

/// Why no file was made.
///
/// Convenience: the refusal of `read` and `join`, which
/// `src/bin/support/storage_film.rs` calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mp4Refusal {
    /// Not an MP4 or MOV, or one with a broken table.
    Shape,
    /// A film in fragments, or one without a picture track.
    Kind,
    /// Two clips whose pictures have different sizes: joining them needs a
    /// new encoding, which this never does.
    Mixed,
    /// A frame that is not in its source.
    Frame,
}

type Result<T> = core::result::Result<T, Mp4Refusal>;

/// One packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    at: u64,
    size: u32,
    /// How long it is shown, in the track's time.
    lasts: u32,
    /// When it is shown and when it is decoded, there.
    shown: i64,
    decoded: u64,
    key: bool,
    /// The number of its description, from 0.
    kind: u32,
}

/// One track.
///
/// Convenience: a track of a film, which `crates/bud-origin/src/import.rs`
/// measures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    /// Units a second.
    pub scale: u32,
    /// Its sample descriptions, untouched.
    kinds: Vec<Vec<u8>>,
    samples: Vec<Sample>,
    /// Samples by the time they are shown, from the first a player shows.
    order: Vec<usize>,
    /// What of `tkhd` turns and sizes the picture: the last 44 bytes.
    shape: [u8; 44],
}

/// The tracks an edit needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Film {
    /// The picture.
    pub video: Track,
    /// The first sound.
    pub audio: Option<Track>,
}

fn be32(b: &[u8], at: usize) -> Result<u32> {
    let four = b.get(at..).and_then(|b| b.first_chunk::<4>());
    four.map(|f| u32::from_be_bytes(*f))
        .ok_or(Mp4Refusal::Shape)
}

fn be64(b: &[u8], at: usize) -> Result<u64> {
    let eight = b.get(at..).and_then(|b| b.first_chunk::<8>());
    eight
        .map(|f| u64::from_be_bytes(*f))
        .ok_or(Mp4Refusal::Shape)
}

/// The boxes in `b`: name and content.
fn boxes(mut b: &[u8]) -> Result<Vec<([u8; 4], &[u8])>> {
    let mut out = Vec::new();
    while b.len() >= 8 {
        let name: [u8; 4] = b
            .get(4..8)
            .and_then(|n| n.try_into().ok())
            .ok_or(Mp4Refusal::Shape)?;
        let (head, size) = match be32(b, 0)? {
            // To the end of the file.
            0 => (8, b.len() as u64),
            1 => (16, be64(b, 8)?),
            n => (8, u64::from(n)),
        };
        let size = usize::try_from(size).map_err(|_| Mp4Refusal::Shape)?;
        let body = b.get(head..size).ok_or(Mp4Refusal::Shape)?;
        out.push((name, body));
        b = b.get(size..).ok_or(Mp4Refusal::Shape)?;
    }
    Ok(out)
}

fn child<'a>(b: &'a [u8], path: &[&[u8; 4]]) -> Result<Option<&'a [u8]>> {
    let mut here = b;
    for name in path {
        match boxes(here)?.into_iter().find(|(n, _)| n == *name) {
            Some((_, body)) => here = body,
            None => return Ok(None),
        }
    }
    Ok(Some(here))
}

fn needed<'a>(b: &'a [u8], path: &[&[u8; 4]]) -> Result<&'a [u8]> {
    child(b, path)?.ok_or(Mp4Refusal::Shape)
}

/// The rows of a table with a version, flags and a count, `width` bytes
/// each. The count is held against the bytes that are there.
fn rows(table: &[u8], head: usize, width: usize) -> Result<std::slice::ChunksExact<'_, u8>> {
    let n = be32(table, head)? as usize;
    let from = head + 4;
    let to = n
        .checked_mul(width)
        .and_then(|len| from.checked_add(len))
        .ok_or(Mp4Refusal::Shape)?;
    Ok(table
        .get(from..to)
        .ok_or(Mp4Refusal::Shape)?
        .chunks_exact(width))
}

impl Track {
    fn read(trak: &[u8], file: u64) -> Result<Self> {
        let tkhd = needed(trak, &[b"tkhd"])?;
        let shape = tkhd.last_chunk::<44>().ok_or(Mp4Refusal::Shape)?;
        let mdhd = needed(trak, &[b"mdia", b"mdhd"])?;
        let scale = be32(mdhd, if mdhd.first() == Some(&1) { 20 } else { 12 })?;
        let stbl = needed(trak, &[b"mdia", b"minf", b"stbl"])?;
        let kinds: Vec<Vec<u8>> = {
            let stsd = needed(stbl, &[b"stsd"])?;
            let mut rest = stsd.get(8..).ok_or(Mp4Refusal::Shape)?;
            let mut out = Vec::new();
            while !rest.is_empty() {
                let size = be32(rest, 0)? as usize;
                if size < 8 {
                    return Err(Mp4Refusal::Shape);
                }
                let (one, tail) = rest.split_at_checked(size).ok_or(Mp4Refusal::Shape)?;
                out.push(one.to_vec());
                rest = tail;
            }
            out
        };
        let stsz = needed(stbl, &[b"stsz"])?;
        let one_size = be32(stsz, 4)?;
        let sizes: Vec<u32> = if one_size == 0 {
            rows(stsz, 8, 4)?
                .map(|r| be32(r, 0))
                .collect::<Result<_>>()?
        } else {
            let n = be32(stsz, 8)?;
            if u64::from(n) * u64::from(one_size) > file {
                return Err(Mp4Refusal::Shape);
            }
            vec![one_size; n as usize]
        };
        let n = sizes.len();
        let mut lasts = Vec::with_capacity(n);
        for r in rows(needed(stbl, &[b"stts"])?, 4, 8)? {
            let (many, each) = (be32(r, 0)? as usize, be32(r, 4)?);
            if many > n - lasts.len() {
                return Err(Mp4Refusal::Shape);
            }
            lasts.resize(lasts.len() + many, each);
        }
        let mut later = Vec::with_capacity(n);
        if let Some(ctts) = child(stbl, &[b"ctts"])? {
            for r in rows(ctts, 4, 8)? {
                let (many, by) = (be32(r, 0)? as usize, be32(r, 4)?);
                if many > n - later.len() {
                    return Err(Mp4Refusal::Shape);
                }
                later.resize(later.len() + many, i64::from(by as i32));
            }
        } else {
            later.resize(n, 0);
        }
        if lasts.len() != n || later.len() != n {
            return Err(Mp4Refusal::Shape);
        }
        let keys: Option<Vec<u32>> = child(stbl, &[b"stss"])?
            .map(|t| rows(t, 4, 4)?.map(|r| be32(r, 0)).collect())
            .transpose()?;
        let chunks: Vec<u64> = match child(stbl, &[b"stco"])? {
            Some(t) => rows(t, 4, 4)?
                .map(|r| be32(r, 0).map(u64::from))
                .collect::<Result<_>>()?,
            None => rows(needed(stbl, &[b"co64"])?, 4, 8)?
                .map(|r| be64(r, 0))
                .collect::<Result<_>>()?,
        };
        let runs: Vec<[u32; 3]> = rows(needed(stbl, &[b"stsc"])?, 4, 12)?
            .map(|r| Ok([be32(r, 0)?, be32(r, 4)?, be32(r, 8)?]))
            .collect::<Result<_>>()?;
        let mut samples = Vec::with_capacity(n);
        let mut decoded = 0u64;
        let mut run = 0usize;
        for (number, start) in (1u32..).zip(chunks) {
            while runs.get(run + 1).is_some_and(|r| r[0] <= number) {
                run += 1;
            }
            let [_, many, kind] = *runs.get(run).ok_or(Mp4Refusal::Shape)?;
            let kind = kind.checked_sub(1).ok_or(Mp4Refusal::Shape)?;
            if kind as usize >= kinds.len() {
                return Err(Mp4Refusal::Shape);
            }
            let mut at = start;
            for _ in 0..many {
                let i = samples.len();
                let (Some(size), Some(lasts), Some(later)) =
                    (sizes.get(i), lasts.get(i), later.get(i))
                else {
                    break;
                };
                let end = at.checked_add(u64::from(*size)).ok_or(Mp4Refusal::Shape)?;
                if end > file {
                    return Err(Mp4Refusal::Shape);
                }
                samples.push(Sample {
                    at,
                    size: *size,
                    lasts: *lasts,
                    shown: i64::try_from(decoded).map_err(|_| Mp4Refusal::Shape)? + later,
                    decoded,
                    key: keys
                        .as_ref()
                        .is_none_or(|k| k.binary_search(&(i as u32 + 1)).is_ok()),
                    kind,
                });
                decoded += u64::from(*lasts);
                at = end;
            }
        }
        if samples.len() != n || n == 0 || scale == 0 || kinds.is_empty() {
            return Err(Mp4Refusal::Shape);
        }
        // The first moment a player shows: a camera lets its film begin
        // after the frames it only decodes.
        let start = match child(trak, &[b"edts", b"elst"])? {
            Some(elst) => {
                let wide = elst.first() == Some(&1);
                rows(elst, 4, if wide { 20 } else { 12 })?
                    .map(|r| {
                        Ok(if wide {
                            be64(r, 8)? as i64
                        } else {
                            i64::from(be32(r, 4)? as i32)
                        })
                    })
                    .collect::<Result<Vec<i64>>>()?
                    .into_iter()
                    .find(|t| *t >= 0)
                    .unwrap_or(0)
            }
            None => i64::MIN,
        };
        let mut order: Vec<usize> = (0..n)
            .filter(|i| samples[*i].shown + i64::from(samples[*i].lasts) > start)
            .collect();
        order.sort_by_key(|i| samples[*i].shown);
        Ok(Self {
            scale,
            kinds,
            samples,
            order,
            shape: *shape,
        })
    }

    /// The frames a player shows.
    #[must_use]
    pub fn frames(&self) -> usize {
        self.order.len()
    }

    /// Every frame in the order it is shown: where its packet lies in the
    /// file, how long the packet is, and when it is shown in milliseconds.
    #[must_use]
    pub fn packets(&self) -> Vec<(u64, u32, u64)> {
        (0..self.order.len())
            .filter_map(|n| {
                let sample = self.samples.get(*self.order.get(n)?)?;
                Some((sample.at, sample.size, self.when(n)?))
            })
            .collect()
    }

    /// When frame `n` is shown, from the first, in milliseconds.
    #[must_use]
    pub fn when(&self, n: usize) -> Option<u64> {
        let first = self.samples.get(*self.order.first()?)?.shown;
        let here = self.samples.get(*self.order.get(n)?)?.shown;
        Some(u64::try_from(here - first).ok()? * 1_000 / u64::from(self.scale))
    }

    /// Its frames a second, as the count over the time they take.
    #[must_use]
    pub fn rate(&self) -> (u32, u32) {
        let time: u64 = self
            .order
            .iter()
            .filter_map(|i| self.samples.get(*i))
            .map(|s| u64::from(s.lasts))
            .sum();
        let (mut a, mut b) = (self.order.len() as u64 * u64::from(self.scale), time.max(1));
        let (mut x, mut y) = (a, b);
        while y != 0 {
            (x, y) = (y, x % y);
        }
        (a, b) = (a / x.max(1), b / x.max(1));
        while a > u64::from(u32::MAX) || b > u64::from(u32::MAX) {
            (a, b) = (a / 2, b / 2);
        }
        (a as u32, (b as u32).max(1))
    }

    /// Its picture's size, before it is turned.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        let [.., w0, w1, _, _, h0, h1, _, _] = self.shape;
        (u16::from_be_bytes([w0, w1]), u16::from_be_bytes([h0, h1]))
    }

    /// The packets that hold what is shown from `from` to `to`, in the
    /// track's time: from the key frame before it, in decoding order.
    fn holding(&self, from: i64, to: i64) -> Result<Range<usize>> {
        let inside = |s: &Sample| s.shown < to && s.shown + i64::from(s.lasts) > from;
        let first = self
            .samples
            .iter()
            .position(inside)
            .ok_or(Mp4Refusal::Frame)?;
        let last = self
            .samples
            .iter()
            .rposition(inside)
            .ok_or(Mp4Refusal::Frame)?;
        // A frame may lean on a key frame that is shown after it: one that
        // is decoded before it and shown no later than `from` opens all.
        let start = self
            .samples
            .get(..=first)
            .and_then(|s| s.iter().rposition(|s| s.key && s.shown <= from))
            .or_else(|| {
                self.samples
                    .get(..=first)
                    .and_then(|s| s.iter().rposition(|s| s.key))
            })
            .ok_or(Mp4Refusal::Shape)?;
        Ok(start..last + 1)
    }
}

/// Reads the tables of a film.
///
/// # Errors
///
/// [`Mp4Refusal`].
pub fn read(file: &[u8]) -> Result<Film> {
    let moov = child(file, &[b"moov"])?.ok_or(Mp4Refusal::Kind)?;
    let mut video = None;
    let mut audio = None;
    for (name, body) in boxes(moov)? {
        if &name == b"mvex" {
            return Err(Mp4Refusal::Kind);
        }
        if &name != b"trak" {
            continue;
        }
        let kind = needed(body, &[b"mdia", b"hdlr"])?.get(8..12);
        let slot = match kind {
            Some(b"vide") => &mut video,
            Some(b"soun") => &mut audio,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(Track::read(body, file.len() as u64)?);
        }
    }
    Ok(Film {
        video: video.ok_or(Mp4Refusal::Kind)?,
        audio,
    })
}

/// A cut: the place of its source, its first frame and its count.
pub type Cut = (usize, u32, u32);

fn atom(name: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = ((len + 8) as u32).to_be_bytes().to_vec();
    out.extend(name);
    parts.iter().for_each(|p| out.extend(*p));
    out
}

/// A table: version and flags 0, a count and its rows.
fn table(name: &[u8; 4], rows: &[Vec<u8>]) -> Vec<u8> {
    let count = (rows.len() as u32).to_be_bytes();
    atom(name, &[&[0; 4], &count, &rows.concat()])
}

fn words(all: &[u32]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// A track while it is written.
#[derive(Default)]
struct Writing {
    scale: u64,
    kinds: Vec<Vec<u8>>,
    /// Sample, its duration and its shift, in the new time.
    samples: Vec<(u32, u64, i64, bool)>,
    /// Chunk: where in the media, how many samples, which description.
    chunks: Vec<(u64, u32, u32)>,
    /// What a player shows: how long and from where, in the new time.
    edits: Vec<(u64, u64)>,
    time: u64,
}

fn runs<T: PartialEq + Copy>(all: impl Iterator<Item = T>) -> Vec<(u32, T)> {
    let mut out: Vec<(u32, T)> = Vec::new();
    for v in all {
        match out.last_mut() {
            Some((n, last)) if *last == v => *n += 1,
            _ => out.push((1, v)),
        }
    }
    out
}

impl Writing {
    /// Takes the packets of one stretch in, and says where its shown part
    /// begins in the new track.
    fn begin(&mut self, track: &Track, packets: &Range<usize>, from: i64, to: i64) -> Result<()> {
        let times = self.scale / u64::from(track.scale);
        let first = track
            .samples
            .get(packets.start)
            .ok_or(Mp4Refusal::Frame)?
            .decoded;
        let ahead = from - i64::try_from(first).map_err(|_| Mp4Refusal::Shape)?;
        let ahead = u64::try_from(ahead.max(0)).unwrap_or(0) * times;
        let lasts = u64::try_from(to - from).map_err(|_| Mp4Refusal::Shape)? * times;
        self.edits.push((lasts, self.time + ahead));
        Ok(())
    }

    /// Copies a run of packets as one chunk or more.
    fn copy(
        &mut self,
        track: &Track,
        file: &[u8],
        packets: Range<usize>,
        media: &mut Vec<u8>,
    ) -> Result<()> {
        let times = self.scale / u64::from(track.scale);
        let mut last = None;
        for s in track.samples.get(packets).ok_or(Mp4Refusal::Frame)? {
            let kind = track.kinds.get(s.kind as usize).ok_or(Mp4Refusal::Shape)?;
            let kind = self
                .kinds
                .iter()
                .position(|k| k == kind)
                .unwrap_or_else(|| {
                    self.kinds.push(kind.clone());
                    self.kinds.len() - 1
                });
            if last == Some(kind) {
                if let Some(chunk) = self.chunks.last_mut() {
                    chunk.1 += 1;
                }
            } else {
                self.chunks.push((media.len() as u64, 1, kind as u32 + 1));
                last = Some(kind);
            }
            let from = usize::try_from(s.at).map_err(|_| Mp4Refusal::Shape)?;
            media.extend(
                file.get(from..from + s.size as usize)
                    .ok_or(Mp4Refusal::Shape)?,
            );
            let lasts = u64::from(s.lasts) * times;
            let decoded = i64::try_from(s.decoded).map_err(|_| Mp4Refusal::Shape)?;
            let later = (s.shown - decoded) * times as i64;
            self.samples.push((s.size, lasts, later, s.key));
            self.time += lasts;
        }
        Ok(())
    }

    fn trak(&self, number: u32, shape: &[u8; 44], kind: &[u8; 4], base: u64) -> Result<Vec<u8>> {
        let small = |v: u64| u32::try_from(v).map_err(|_| Mp4Refusal::Shape);
        let shown: u64 = self.edits.iter().map(|e| e.0).sum();
        // Version 1 throughout: 64 bits of time.
        let mut tkhd = vec![1, 0, 0, 3];
        tkhd.extend([0; 16]);
        tkhd.extend(number.to_be_bytes());
        tkhd.extend([0; 4]);
        tkhd.extend(movie_time(shown, self.scale).to_be_bytes());
        tkhd.extend([0; 12]);
        // The volume stands where the picture has nothing.
        tkhd.extend(if kind == b"soun" {
            [1, 0, 0, 0]
        } else {
            [0; 4]
        });
        tkhd.extend(shape);
        let edits: Vec<Vec<u8>> = self
            .edits
            .iter()
            .map(|(lasts, from)| {
                let lasts = movie_time(*lasts, self.scale).to_be_bytes();
                [&lasts[..], &from.to_be_bytes(), &[0, 1, 0, 0]].concat()
            })
            .collect();
        let count = (edits.len() as u32).to_be_bytes();
        let elst = atom(b"elst", &[&[1, 0, 0, 0], &count, &edits.concat()]);
        let mut mdhd = vec![1, 0, 0, 0];
        mdhd.extend([0; 16]);
        mdhd.extend(small(self.scale)?.to_be_bytes());
        mdhd.extend(self.time.to_be_bytes());
        mdhd.extend([0x55, 0xc4, 0, 0]);
        let hdlr = atom(b"hdlr", &[&[0; 8], kind, &[0; 12], b"bud\0"]);
        let stts: Vec<Vec<u8>> = runs(self.samples.iter().map(|s| s.1))
            .into_iter()
            .map(|(n, v)| Ok(words(&[n, small(v)?])))
            .collect::<Result<_>>()?;
        let ctts: Vec<Vec<u8>> = runs(self.samples.iter().map(|s| s.2))
            .into_iter()
            .map(|(n, v)| {
                let v = i32::try_from(v).map_err(|_| Mp4Refusal::Shape)?;
                Ok(words(&[n, v as u32]))
            })
            .collect::<Result<_>>()?;
        let ctts = atom(
            b"ctts",
            &[
                &[1, 0, 0, 0],
                &(ctts.len() as u32).to_be_bytes(),
                &ctts.concat(),
            ],
        );
        let sizes: Vec<u32> = self.samples.iter().map(|s| s.0).collect();
        let stsz = atom(
            b"stsz",
            &[&[0; 8], &(sizes.len() as u32).to_be_bytes(), &words(&sizes)],
        );
        let keys: Vec<Vec<u8>> = (1u32..)
            .zip(&self.samples)
            .filter(|(_, s)| s.3)
            .map(|(n, _)| words(&[n]))
            .collect();
        let stss = if keys.len() == self.samples.len() {
            Vec::new()
        } else {
            table(b"stss", &keys)
        };
        let stsc: Vec<Vec<u8>> = (1u32..)
            .zip(&self.chunks)
            .map(|(n, c)| words(&[n, c.1, c.2]))
            .collect();
        let co64: Vec<Vec<u8>> = self
            .chunks
            .iter()
            .map(|c| (base + c.0).to_be_bytes().to_vec())
            .collect();
        let stsd = table(b"stsd", &self.kinds);
        let stbl = atom(
            b"stbl",
            &[
                &stsd,
                &table(b"stts", &stts),
                &ctts,
                &stss,
                &stsz,
                &table(b"stsc", &stsc),
                &table(b"co64", &co64),
            ],
        );
        let head = if kind == b"vide" {
            atom(b"vmhd", &[&[0, 0, 0, 1], &[0; 8]])
        } else {
            atom(b"smhd", &[&[0; 8]])
        };
        let here = atom(b"url ", &[&[0, 0, 0, 1]]);
        let dinf = atom(b"dinf", &[&table(b"dref", &[here])]);
        let minf = atom(b"minf", &[&head, &dinf, &stbl]);
        let mdia = atom(b"mdia", &[&atom(b"mdhd", &[&mdhd]), &hdlr, &minf]);
        Ok(atom(
            b"trak",
            &[&atom(b"tkhd", &[&tkhd]), &atom(b"edts", &[&elst]), &mdia],
        ))
    }
}

/// The units a second of the whole film.
const MOVIE_SCALE: u64 = 90_000;

fn movie_time(time: u64, scale: u64) -> u64 {
    let wide = u128::from(time) * u128::from(MOVIE_SCALE) + u128::from(scale / 2);
    u64::try_from(wide / u128::from(scale.max(1))).unwrap_or(u64::MAX)
}

fn common(all: impl Iterator<Item = u32>) -> Result<u64> {
    let mut out = 1u64;
    for scale in all.map(u64::from) {
        let (mut x, mut y) = (out, scale);
        while y != 0 {
            (x, y) = (y, x % y);
        }
        out = out / x.max(1) * scale;
        if out > u64::from(u32::MAX) {
            return Err(Mp4Refusal::Mixed);
        }
    }
    Ok(out)
}

/// Pictures between two pieces of sound.
const TOGETHER: usize = 30;

/// The file of `cuts` over `files`: every packet in it is a packet of a
/// source, untouched.
///
/// # Errors
///
/// [`Mp4Refusal`].
pub fn join(files: &[&[u8]], cuts: &[Cut]) -> Result<Vec<u8>> {
    let films: Vec<Film> = files.iter().map(|f| read(f)).collect::<Result<_>>()?;
    let first = films.first().ok_or(Mp4Refusal::Kind)?;
    if films.iter().any(|f| f.video.shape != first.video.shape) {
        return Err(Mp4Refusal::Mixed);
    }
    let mut video = Writing {
        scale: common(films.iter().map(|f| f.video.scale))?,
        ..Writing::default()
    };
    // A join where only some clips have sound would shift it against the
    // picture: then the film is silent only when none has any.
    let sounds: Option<Vec<&Track>> = films.iter().map(|f| f.audio.as_ref()).collect();
    if sounds.is_none() && films.iter().any(|f| f.audio.is_some()) {
        return Err(Mp4Refusal::Mixed);
    }
    let mut audio = Writing {
        scale: match &sounds {
            Some(all) => common(all.iter().map(|t| t.scale))?,
            None => 1,
        },
        ..Writing::default()
    };
    let mut media = Vec::new();
    for (source, first, count) in cuts {
        let (film, file) = films
            .get(*source)
            .zip(files.get(*source))
            .ok_or(Mp4Refusal::Frame)?;
        let track = &film.video;
        let last = first
            .checked_add(*count)
            .and_then(|end| end.checked_sub(1))
            .ok_or(Mp4Refusal::Frame)?;
        let shown = |n: u32| {
            track
                .order
                .get(n as usize)
                .and_then(|i| track.samples.get(*i))
                .ok_or(Mp4Refusal::Frame)
        };
        let (from, end) = (shown(*first)?, shown(last)?);
        let (from, to) = (from.shown, end.shown + i64::from(end.lasts));
        let pictures = track.holding(from, to)?;
        video.begin(track, &pictures, from, to)?;
        let mut sound = None;
        if let Some(track_a) = sounds.as_ref().and_then(|all| all.get(*source)) {
            let time = |t: i64| {
                i64::try_from(i128::from(t) * i128::from(track_a.scale) / i128::from(track.scale))
                    .map_err(|_| Mp4Refusal::Shape)
            };
            // The two tracks begin together where a player shows them first.
            let zero = |t: &Track| {
                t.order
                    .first()
                    .and_then(|i| t.samples.get(*i))
                    .map_or(0, |s| s.shown)
            };
            let base = zero(track);
            let (a, b) = (
                zero(track_a) + time(from - base)?,
                zero(track_a) + time(to - base)?,
            );
            // One packet more: a sound codec blends each into the next.
            let packets = track_a.holding(a, b)?;
            let packets = packets.start.saturating_sub(1)..packets.end;
            audio.begin(track_a, &packets, a, b)?;
            sound = Some((*track_a, packets));
        }
        let turns = pictures.len().div_ceil(TOGETHER);
        for turn in 0..turns {
            let from = pictures.start + turn * TOGETHER;
            let to = (from + TOGETHER).min(pictures.end);
            video.copy(track, file, from..to, &mut media)?;
            if let Some((track, packets)) = &sound {
                let part = |n: usize| packets.start + packets.len() * n / turns;
                audio.copy(track, file, part(turn)..part(turn + 1), &mut media)?;
            }
        }
    }
    let ftyp = atom(b"ftyp", &[b"isom", &[0, 0, 2, 0], b"isomiso2mp41"]);
    let base = ftyp.len() as u64 + 16;
    let mut tracks = video.trak(1, &first.video.shape, b"vide", base)?;
    if let Some(first) = sounds.as_ref().and_then(|all| all.first()) {
        tracks.extend(audio.trak(2, &first.shape, b"soun", base)?);
    }
    let shown: u64 = video.edits.iter().map(|e| e.0).sum();
    let mut mvhd = vec![1, 0, 0, 0];
    mvhd.extend([0; 16]);
    mvhd.extend((MOVIE_SCALE as u32).to_be_bytes());
    mvhd.extend(movie_time(shown, video.scale).to_be_bytes());
    mvhd.extend([0, 1, 0, 0, 1, 0]);
    mvhd.extend([0; 10]);
    for n in [1u32 << 16, 0, 0, 0, 1 << 16, 0, 0, 0, 1 << 30] {
        mvhd.extend(n.to_be_bytes());
    }
    mvhd.extend([0; 24]);
    mvhd.extend(3u32.to_be_bytes());
    let moov = atom(b"moov", &[&atom(b"mvhd", &[&mvhd]), &tracks]);
    let mut out = ftyp;
    out.extend([0, 0, 0, 1]);
    out.extend(b"mdat");
    out.extend((media.len() as u64 + 16).to_be_bytes());
    out.extend(media);
    out.extend(moov);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A film of `n` packets nobody can play: pictures of 1/30 second with
    /// a key frame every ten and two frames shown out of order, and sound.
    fn film(seed: u8, n: usize) -> Vec<u8> {
        let track = |scale, lasts, n, size: usize, every| Track {
            scale,
            kinds: vec![atom(b"fake", &[&[seed; 8]])],
            samples: (0..n)
                .map(|i| Sample {
                    at: 0,
                    size: (size + i) as u32,
                    lasts,
                    // Every third and fourth change places.
                    shown: i64::from(lasts)
                        * (i as i64
                            + match (every, i % 10) {
                                (10, 3) => 1,
                                (10, 4) => -1,
                                _ => 0,
                            }),
                    decoded: u64::from(lasts) * i as u64,
                    key: i % every == 0,
                    kind: 0,
                })
                .collect(),
            order: Vec::new(),
            shape: {
                let mut shape = [0; 44];
                shape[36..].copy_from_slice(&[7, 128, 0, 0, 4, 56, 0, 0]);
                shape
            },
        };
        let mut pool = Vec::new();
        let mut placed = |mut t: Track| {
            for (i, s) in t.samples.iter_mut().enumerate() {
                s.at = pool.len() as u64;
                pool.extend((0..s.size).map(|b| (b as usize * 7 + i * 13) as u8 ^ seed));
            }
            t
        };
        let video = placed(track(30_000, 1_000, n, 100, 10));
        let audio = placed(track(48_000, 1_024, n * 48_000 / 30 / 1_024 + 2, 20, 1));
        let mut media = Vec::new();
        let mut trak = Vec::new();
        let base = 16;
        for (number, t, kind) in [(1, &video, b"vide"), (2, &audio, b"soun")] {
            let mut w = Writing {
                scale: t.scale.into(),
                ..Writing::default()
            };
            let end = t.samples.len() as u64 * u64::from(t.samples[0].lasts);
            w.begin(t, &(0..t.samples.len()), 0, end as i64).unwrap();
            w.copy(t, &pool, 0..t.samples.len(), &mut media).unwrap();
            trak.extend(w.trak(number, &t.shape, kind, base).unwrap());
        }
        let mut out = vec![0, 0, 0, 1];
        out.extend(b"mdat");
        out.extend((media.len() as u64 + 16).to_be_bytes());
        out.extend(media);
        out.extend(atom(b"moov", &[&trak]));
        out
    }

    fn packet<'a>(file: &'a [u8], track: &Track, i: usize) -> &'a [u8] {
        let s = track.samples[i];
        &file[s.at as usize..(s.at + u64::from(s.size)) as usize]
    }

    #[test]
    fn a_trim_is_exported_without_recoding() {
        let (a, b) = (film(1, 60), film(2, 40));
        let (fa, fb) = (read(&a).unwrap(), read(&b).unwrap());
        assert_eq!((fa.video.frames(), fa.video.rate()), (60, (30, 1)));
        assert_eq!(fa.video.size(), (1_920, 1_080));
        // From between two key frames, across a clip border.
        let out = join(&[&a, &b], &[(0, 13, 20), (1, 0, 5), (0, 40, 1)]).unwrap();
        let film = read(&out).unwrap();
        // Key frame 10 to frame 32, 0 to 4 of the other, 40.
        let from: Vec<(usize, usize)> = (10..33)
            .map(|i| (0, i))
            .chain((0..5).map(|i| (1, i)))
            .chain([(0, 40)])
            .collect();
        assert_eq!(film.video.samples.len(), from.len());
        for (i, (source, n)) in from.into_iter().enumerate() {
            let (file, track) = [(&a, &fa.video), (&b, &fb.video)][source];
            assert_eq!(packet(&out, &film.video, i), packet(file, track, n));
        }
        // What a player shows is what was asked for, to the frame.
        let moov = child(&out, &[b"moov"]).unwrap().unwrap();
        let elst = needed(moov, &[b"trak", b"edts", b"elst"]).unwrap();
        let edits: Vec<(u64, u64)> = rows(elst, 4, 20)
            .unwrap()
            .map(|r| (be64(r, 0).unwrap(), be64(r, 8).unwrap()))
            .collect();
        assert_eq!(edits, [(60_000, 3_000), (15_000, 23_000), (3_000, 28_000)]);
        let sound = film.audio.unwrap();
        assert_eq!(sound.kinds.len(), 2);
        assert!(sound.samples.len() < 60);
    }

    #[test]
    fn a_broken_film_is_refused_and_never_panics() {
        let whole = film(3, 12);
        let tables = whole.len() - 1_500;
        for n in (0..whole.len()).step_by(37) {
            let _ = read(&whole[..n]);
        }
        for i in tables..whole.len() {
            for bit in [1, 128] {
                let mut bytes = whole.clone();
                bytes[i] ^= bit;
                if read(&bytes).is_ok() {
                    let _ = join(&[&bytes], &[(0, 1, 5)]);
                }
            }
        }
        assert_eq!(read(b""), Err(Mp4Refusal::Kind));
        assert_eq!(join(&[&whole], &[(0, 5, 100)]), Err(Mp4Refusal::Frame));
        assert_eq!(join(&[&whole], &[(1, 0, 1)]), Err(Mp4Refusal::Frame));
    }
}
