//! A file from screen to camera: no network, no account and no fee.
//!
//! The sender shows an [`Offer`]: what the file is called and which contents
//! its film leans on. The receiver, whose screen faces the sender's camera,
//! answers with one code: which of those it does not have. The sender then
//! plays the missing sources and the difference as frames of the fountain,
//! any of which stands in for one that was lost, until the receiver shows
//! that it is done. Nothing here is sealed: who sees the screen sees the
//! file, so the file is one the person means to show.
//!
//! What came is held to the digests of the offer. An offer names a file and
//! says nothing about who made it.

use bud_circle::shelf::Machine;
use bud_core::content_id::ContentId;
use bud_core::fountain::verify::CandidateDecoder;
use bud_core::fountain::SegmentEncoder;
use bud_core::frame::{BudFrame, BUD_FRAME_HEADER_LEN};
use bud_core::limits::Profile;
use bud_core::meter::Meter;
use std::collections::{BTreeMap, BTreeSet};

type Hash = [u8; 32];

const OFFER: &[u8; 4] = b"BAO1";
const LACKS: &[u8; 4] = b"BAL1";
const DONE: &[u8; 4] = b"BAD1";

/// The most sources a film may lean on over the air: their names fit one
/// code beside the file's.
const MOST_SOURCES: usize = 32;
/// The longest name and the longest media type.
const LONGEST_NAME: usize = 200;
/// The most that is played in one go.
pub const LONGEST: u64 = 256 << 20;
/// What one code carries at most.
const CODE: usize = 2_953;

/// Why the two do not understand each other.
///
/// Convenience: the refusal of `Sender` and `Receiver`, which an app shows;
/// `crates/bud-sync/tests/air.rs` reads it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AirError {
    /// Bytes that are no frame of this session.
    #[error("not a frame of this file")]
    Frame,
    /// More than is played in one go, or a profile no code holds.
    #[error("too large to be shown")]
    TooLarge,
    /// What came is not what was offered.
    #[error("the file did not come back as it was offered: {0}")]
    Content(String),
}

/// A content the film leans on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lean {
    /// The digest of the content.
    pub digest: Hash,
    /// How long its own film is, should it have to be played.
    pub film: u64,
}

/// The first code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// What tells this session's frames from another's.
    pub session: [u8; 5],
    /// The bytes of a symbol.
    pub symbol: u16,
    /// The digest of the content.
    pub digest: Hash,
    /// The length of the film.
    pub film: u64,
    /// The file's name.
    pub name: String,
    /// Its media type.
    pub kind: String,
    /// What it leans on.
    pub sources: Vec<Lean>,
}

fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N], AirError> {
    let (head, rest) = b.split_first_chunk::<N>().ok_or(AirError::Frame)?;
    *b = rest;
    Ok(*head)
}

fn text(b: &mut &[u8]) -> Result<String, AirError> {
    let [n] = take(b)?;
    let (head, rest) = b.split_at_checked(usize::from(n)).ok_or(AirError::Frame)?;
    *b = rest;
    let text = core::str::from_utf8(head).map_err(|_| AirError::Frame)?;
    if head.len() > LONGEST_NAME || text.chars().any(char::is_control) {
        return Err(AirError::Frame);
    }
    Ok(text.into())
}

/// A name as it is shown and kept: the last part of a path, and short.
fn short(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut out: String = last.chars().filter(|c| !c.is_control()).collect();
    while out.len() > LONGEST_NAME {
        out.pop();
    }
    out
}

impl Offer {
    /// The bytes of its code.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = OFFER.to_vec();
        out.extend(self.session);
        out.extend(self.symbol.to_le_bytes());
        out.extend(self.digest);
        out.extend(self.film.to_le_bytes());
        for word in [&self.name, &self.kind] {
            out.push(word.len() as u8);
            out.extend(word.as_bytes());
        }
        out.push(self.sources.len() as u8);
        for s in &self.sources {
            out.extend(s.digest);
            out.extend(s.film.to_le_bytes());
        }
        out
    }

    /// The offer a code holds.
    ///
    /// # Errors
    ///
    /// [`AirError::Frame`] for anything else, [`AirError::TooLarge`] for one
    /// nobody could take in.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, AirError> {
        let b = &mut bytes;
        if &take::<4>(b)? != OFFER {
            return Err(AirError::Frame);
        }
        let mut offer = Self {
            session: take(b)?,
            symbol: u16::from_le_bytes(take(b)?),
            digest: take(b)?,
            film: u64::from_le_bytes(take(b)?),
            name: text(b)?,
            kind: text(b)?,
            sources: Vec::new(),
        };
        let [n] = take(b)?;
        if usize::from(n) > MOST_SOURCES || short(&offer.name) != offer.name {
            return Err(AirError::Frame);
        }
        for _ in 0..n {
            offer.sources.push(Lean {
                digest: take(b)?,
                film: u64::from_le_bytes(take(b)?),
            });
        }
        if !b.is_empty() {
            return Err(AirError::Frame);
        }
        profile(offer.symbol)?;
        let all = offer
            .sources
            .iter()
            .try_fold(offer.film, |all, s| all.checked_add(s.film));
        if offer.film == 0 || all.is_none_or(|all| all > LONGEST) {
            return Err(AirError::TooLarge);
        }
        Ok(offer)
    }

    /// The bytes that are played when these sources are missing.
    fn plays(&self, lacks: u32) -> Vec<u64> {
        let missing = |i: usize| lacks >> i & 1 == 1;
        let sources = self.sources.iter().enumerate();
        sources
            .filter_map(|(i, s)| missing(i).then_some(s.film))
            .chain([self.film])
            .collect()
    }
}

/// P0 with symbols of another size: the wire of one fits one code.
fn profile(symbol: u16) -> Result<Profile, AirError> {
    let wire = usize::from(symbol) + BUD_FRAME_HEADER_LEN;
    if symbol < 64 || wire > CODE {
        return Err(AirError::TooLarge);
    }
    Ok(Profile {
        symbol_size: symbol,
        ..Profile::P0
    })
}

fn segments(all: u64, profile: &Profile) -> u64 {
    all.div_ceil(profile.segment_bytes())
}

fn place(session: [u8; 5], segment: u64) -> u64 {
    let [a, b, c, d, e] = session;
    u64::from_be_bytes([0, 0, 0, a, b, c, d, e]) << 24 | segment
}

/// A source of the file that is offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The digest of its content.
    pub digest: Hash,
    /// Its film, leaning on nothing.
    pub film: Vec<u8>,
}

/// What the sender's camera saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// The receiver said what it lacks: play.
    Play,
    /// The receiver has the file: stop.
    Done,
}

/// The sender.
pub struct Sender {
    offer: Offer,
    films: Vec<Vec<u8>>,
    profile: Profile,
    /// What is played, once the answer is in.
    stream: Option<Vec<u8>>,
    coders: BTreeMap<u64, SegmentEncoder>,
    next: u64,
    done: bool,
}

impl Sender {
    /// Offers the content `film` plays, which leans on `sources` in this
    /// order. `symbol` is how much one code carries: less of it stands in a
    /// coarser code.
    ///
    /// # Errors
    ///
    /// [`AirError::TooLarge`].
    pub fn new(
        session: [u8; 5],
        (name, kind): (&str, &str),
        digest: Hash,
        film: Vec<u8>,
        sources: Vec<Source>,
        symbol: u16,
    ) -> Result<Self, AirError> {
        if sources.len() > MOST_SOURCES {
            return Err(AirError::TooLarge);
        }
        let offer = Offer {
            session,
            symbol,
            digest,
            film: film.len() as u64,
            name: short(name),
            kind: short(kind),
            sources: sources
                .iter()
                .map(|s| Lean {
                    digest: s.digest,
                    film: s.film.len() as u64,
                })
                .collect(),
        };
        // What a receiver would refuse is not offered.
        let offer = Offer::decode(&offer.encode())?;
        Ok(Self {
            profile: profile(symbol)?,
            offer,
            films: sources.into_iter().map(|s| s.film).chain([film]).collect(),
            stream: None,
            coders: BTreeMap::new(),
            next: 0,
            done: false,
        })
    }

    /// The code to show now; `None` when the receiver is done. Until the
    /// answer is in it is the offer.
    ///
    /// # Errors
    ///
    /// [`AirError::TooLarge`] when the fountain runs dry, which takes more
    /// frames than anybody watches.
    pub fn show(&mut self) -> Result<Option<Vec<u8>>, AirError> {
        if self.done {
            return Ok(None);
        }
        let Some(stream) = &self.stream else {
            return Ok(Some(self.offer.encode()));
        };
        let size = u64::from(self.profile.symbol_size);
        let long = self.profile.segment_bytes();
        let count = segments(stream.len() as u64, &self.profile);
        let own = (stream.len() as u64).div_ceil(size);
        // Every symbol once, then a fresh one of every segment in turn.
        let (segment, esi) = match self.next.checked_sub(own) {
            None => (
                self.next / u64::from(self.profile.k_max),
                self.next % u64::from(self.profile.k_max),
            ),
            Some(more) => (more % count, more / count),
        };
        let from = usize::try_from(segment * long).map_err(|_| AirError::TooLarge)?;
        let part = stream.get(from..).unwrap_or_default();
        let part = part.chunks(long as usize).next().unwrap_or_default();
        let k = (part.len() as u64).div_ceil(size);
        let small = |v: u64| u32::try_from(v).map_err(|_| AirError::TooLarge);
        let (esi, data) = if self.next < own {
            let mut data = part
                .chunks(size as usize)
                .nth(esi as usize)
                .unwrap_or_default()
                .to_vec();
            data.resize(size as usize, 0);
            (small(esi)?, data)
        } else {
            let coder = match self.coders.entry(segment) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => e.insert(
                    SegmentEncoder::new(segment, part, &self.profile)
                        .map_err(|_| AirError::TooLarge)?,
                ),
            };
            let symbol = coder
                .repair_symbols(small(esi)?, 1)
                .ok()
                .and_then(|mut s| s.pop())
                .ok_or(AirError::TooLarge)?;
            (symbol.esi, symbol.data)
        };
        let frame = BudFrame::from_symbol(
            bud_core::fountain::Symbol {
                segment: place(self.offer.session, segment),
                esi,
                data,
            },
            small(part.len() as u64)?,
            small(k)?,
        )
        .map_err(|_| AirError::Frame)?;
        self.next += 1;
        Ok(Some(frame.encode_wire()))
    }

    /// A code the receiver shows.
    ///
    /// # Errors
    ///
    /// [`AirError::Frame`] for a code that is not this session's.
    pub fn hear(&mut self, mut code: &[u8]) -> Result<Heard, AirError> {
        let b = &mut code;
        let word = take::<4>(b)?;
        if take::<5>(b)? != self.offer.session {
            return Err(AirError::Frame);
        }
        if &word == DONE && b.is_empty() {
            self.done = true;
            return Ok(Heard::Done);
        }
        if &word != LACKS {
            return Err(AirError::Frame);
        }
        let lacks = u32::from_le_bytes(take(b)?);
        if !b.is_empty() || u64::from(lacks) >> self.offer.sources.len() != 0 {
            return Err(AirError::Frame);
        }
        // The answer stands still on the receiver's screen: it is seen many
        // times and starts nothing anew.
        if self.stream.is_none() {
            let last = self.films.len().saturating_sub(1);
            let played = self.films.iter().enumerate();
            let played = played.filter(|(i, _)| *i == last || lacks >> i & 1 == 1);
            self.stream = Some(played.flat_map(|(_, f)| f.iter().copied()).collect());
        }
        Ok(Heard::Play)
    }

    /// The codes of the answer, without a lost one.
    #[must_use]
    pub fn codes(&self) -> Option<u64> {
        let all = self.stream.as_ref()?.len() as u64;
        Some(all.div_ceil(u64::from(self.profile.symbol_size)))
    }
}

/// A file that came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Came {
    /// Its name.
    pub name: String,
    /// Its media type.
    pub kind: String,
    /// Its bytes.
    pub content: Vec<u8>,
    /// The sources that came with it.
    pub sources: Vec<Vec<u8>>,
}

enum Part {
    Coming(Box<CandidateDecoder>),
    Whole(Vec<u8>),
}

/// The receiver.
pub struct Receiver {
    offer: Offer,
    profile: Profile,
    /// The sources it has, in the offer's order.
    held: Vec<Option<Vec<u8>>>,
    all: u64,
    parts: BTreeMap<u64, Part>,
    seen: BTreeSet<(u64, u32)>,
    came: Option<Came>,
}

impl Receiver {
    /// Takes an offer up. `find` looks a digest up among what the person
    /// has.
    ///
    /// # Errors
    ///
    /// As [`Offer::decode`].
    pub fn new(
        code: &[u8],
        mut find: impl FnMut(&Hash) -> Option<Vec<u8>>,
    ) -> Result<Self, AirError> {
        let offer = Offer::decode(code)?;
        let held: Vec<Option<Vec<u8>>> = offer
            .sources
            .iter()
            .map(|s| find(&s.digest).filter(|c| ContentId::public(c).digest == s.digest))
            .collect();
        let mut out = Self {
            profile: profile(offer.symbol)?,
            all: 0,
            offer,
            held,
            parts: BTreeMap::new(),
            seen: BTreeSet::new(),
            came: None,
        };
        out.all = out.offer.plays(out.lacks()).iter().sum();
        Ok(out)
    }

    /// What is offered.
    #[must_use]
    pub const fn offer(&self) -> &Offer {
        &self.offer
    }

    fn lacks(&self) -> u32 {
        let held = self.held.iter().enumerate();
        held.fold(0, |all, (i, h)| all | u32::from(h.is_none()) << i)
    }

    /// The code to show: what is missing, then that all is here.
    #[must_use]
    pub fn show(&self) -> Vec<u8> {
        if self.came.is_some() {
            return [&DONE[..], &self.offer.session].concat();
        }
        [&LACKS[..], &self.offer.session, &self.lacks().to_le_bytes()].concat()
    }

    /// Codes read, and codes that are needed at least.
    #[must_use]
    pub fn progress(&self) -> (u64, u64) {
        let size = u64::from(self.profile.symbol_size);
        (self.seen.len() as u64, self.all.div_ceil(size))
    }

    /// A code the sender shows; the file once it is whole.
    ///
    /// # Errors
    ///
    /// [`AirError::Frame`] for a code of something else, which costs
    /// nothing; [`AirError::Content`] when all is here and is not what was
    /// offered: the receiver then starts anew.
    pub fn see(&mut self, code: &[u8], machine: &dyn Machine) -> Result<Option<&Came>, AirError> {
        if self.came.is_some() || code.starts_with(OFFER) {
            return Ok(self.came.as_ref());
        }
        let mut meter = Meter::for_object(1 << 16);
        let frame = BudFrame::decode_wire(code, &mut meter).map_err(|_| AirError::Frame)?;
        let segment = frame.segment ^ place(self.offer.session, 0);
        let count = segments(self.all, &self.profile);
        let long = self.profile.segment_bytes();
        let len = if segment + 1 < count {
            long
        } else {
            self.all - (count - 1) * long
        };
        let size = usize::from(self.profile.symbol_size);
        if segment >= count || u64::from(frame.segment_len) != len || frame.data.len() != size {
            return Err(AirError::Frame);
        }
        let esi = frame.esi;
        if !self.seen.insert((segment, esi)) {
            return Ok(None);
        }
        let part = match self.parts.entry(segment) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let decoder = CandidateDecoder::new(segment, len, &self.profile)
                    .map_err(|_| AirError::Frame)?;
                e.insert(Part::Coming(Box::new(decoder)))
            }
        };
        let Part::Coming(decoder) = part else {
            return Ok(None);
        };
        let mut symbol = frame.into_symbol();
        symbol.segment = segment;
        let whole = decoder
            .push(symbol, &mut meter)
            .map_err(|_| AirError::Frame)?;
        if !whole {
            return Ok(None);
        }
        let Some(Part::Coming(decoder)) = self.parts.remove(&segment) else {
            return Ok(None);
        };
        let bytes = decoder
            .into_candidate()
            .ok_or(AirError::Frame)?
            .into_bytes();
        self.parts.insert(segment, Part::Whole(bytes));
        let whole = self.parts.values().filter(|p| matches!(p, Part::Whole(_)));
        if whole.count() as u64 != count {
            return Ok(None);
        }
        match self.put_together(machine) {
            Ok(came) => self.came = Some(came),
            Err(e) => {
                self.parts.clear();
                self.seen.clear();
                return Err(e);
            }
        }
        Ok(self.came.as_ref())
    }

    fn put_together(&self, machine: &dyn Machine) -> Result<Came, AirError> {
        let stream: Vec<u8> = self
            .parts
            .values()
            .flat_map(|p| match p {
                Part::Whole(bytes) => bytes.as_slice(),
                Part::Coming(_) => &[],
            })
            .copied()
            .collect();
        let mut rest = stream.as_slice();
        let mut next = |len: u64| {
            let cut = usize::try_from(len).unwrap_or(usize::MAX);
            let (film, tail) = rest.split_at_checked(cut).ok_or(AirError::Frame)?;
            rest = tail;
            Ok::<_, AirError>(film)
        };
        let play = |film: &[u8], sources: &[Vec<u8>], digest: &Hash| {
            let content = machine.play(film, sources).map_err(AirError::Content)?;
            if ContentId::public(&content).digest == *digest {
                Ok(content)
            } else {
                Err(AirError::Content("another content".into()))
            }
        };
        let mut sources = Vec::new();
        let mut came = Vec::new();
        for (lean, held) in self.offer.sources.iter().zip(&self.held) {
            let content = if let Some(content) = held {
                content.clone()
            } else {
                let content = play(next(lean.film)?, &[], &lean.digest)?;
                came.push(content.clone());
                content
            };
            sources.push(content);
        }
        Ok(Came {
            name: self.offer.name.clone(),
            kind: self.offer.kind.clone(),
            content: play(next(self.offer.film)?, &sources, &self.offer.digest)?,
            sources: came,
        })
    }
}
