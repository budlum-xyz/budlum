//! Finding the slices of a film in its file, and putting them back.

use crate::bits::{
    start_states, Bad, Bins, BitReader, BitWriter, Bits, CabacReader, CabacWriter, Res,
};
use crate::hevc;
use crate::mix::{Coder, Reader, Writer};
use crate::model::Model;
use crate::syntax::{
    pps, slice_header, sps, Codes, Kind, Mb, Picture, Pps, Reading, Seen, Slice, Sps, SKIP,
};
use crate::wide;
use std::ops::Range;

/// Payload bytes without the bytes that keep start codes away.
pub fn unescape(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut from = 0;
    let mut i = 2;
    while i < nal.len() {
        if nal[i] > 3 {
            i += 3;
        } else if nal[i] == 3 && nal[i - 1] == 0 && nal[i - 2] == 0 {
            out.extend_from_slice(&nal[from..i]);
            from = i + 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    out.extend_from_slice(&nal[from.min(nal.len())..]);
    out
}

/// The other way.
pub fn escape(payload: &[u8], out: &mut Vec<u8>) {
    let mut zeros = 0;
    for &b in payload {
        if zeros >= 2 && b <= 3 {
            out.push(3);
            zeros = 0;
        }
        out.push(b);
        zeros = if b == 0 { zeros + 1 } else { 0 };
    }
}

/// Parameter sets seen so far.
///
/// Convenience: the parameter sets of an H.264 film, inside the crate.
#[derive(Default, Clone)]
pub struct Sets {
    pub sps: Vec<Sps>,
    pub pps: Vec<Pps>,
    /// The boxes they came from.
    boxes: Vec<Vec<u8>>,
}

impl Sets {
    pub fn take(&mut self, nal: &[u8]) {
        if nal.len() < 4 {
            return;
        }
        let payload = unescape(&nal[1..]);
        match nal[0] & 31 {
            7 => {
                if let Ok(s) = sps(&payload) {
                    self.sps.retain(|o| o.id != s.id);
                    self.sps.push(s);
                }
            }
            8 => {
                if let Ok(p) = pps(&payload) {
                    self.pps.retain(|o| o.id != p.id);
                    self.pps.push(p);
                }
            }
            _ => {}
        }
    }
    /// Take what a box holds that starts `b`, unless it is known already.
    fn take_box(&mut self, b: &[u8]) -> Option<usize> {
        // A box broken off says nothing.
        let mut more = self.clone();
        let n = more.take_config(b)?;
        if self.boxes.len() < MOST_BOXES && !self.boxes.iter().any(|o| o == &b[..n]) {
            more.boxes.push(b[..n].to_vec());
            *self = more;
        }
        Some(n)
    }
    /// All boxes again, as [`sets_of`] finds them.
    fn boxes(&self) -> Vec<u8> {
        self.boxes
            .iter()
            .flat_map(|b| [b"avcC", b.as_slice()].concat())
            .collect()
    }
    /// The sets of an `avcC` box; gives how much of it was read.
    fn take_config(&mut self, b: &[u8]) -> Option<usize> {
        if *b.first()? != 1 {
            return None;
        }
        let mut at = 6;
        for round in 0..2 {
            let n = usize::from(*b.get(at - 1)? & if round == 0 { 31 } else { 255 });
            for _ in 0..n {
                let len = usize::from(*b.get(at)?) << 8 | usize::from(*b.get(at + 1)?);
                self.take(b.get(at + 2..at + 2 + len)?);
                at += 2 + len;
            }
            at += 1;
        }
        Some(at - 1)
    }
}

/// One slice taken apart.
pub struct Taken {
    pub slice: Slice,
    pub sps: usize,
    pub pps: usize,
    pub mbs: Vec<Mb>,
}

/// Read all macroblocks of a slice, writing them again beside it; the slice is
/// taken only when what was written is what was read. With `open`, something
/// else may follow the slice in `payload`.
pub fn take_slice(
    payload: &[u8],
    slice: &Slice,
    sps: &Sps,
    pps: &Pps,
    codes: &Codes,
    pic: &mut Picture,
    number: u32,
    open: bool,
) -> Res<Vec<Mb>> {
    let total = sps.width * sps.height;
    let mut mbs = Vec::new();
    let mut reading = Reading {
        slice,
        direct8: sps.direct8,
        t8: pps.t8,
        number,
        qp: slice.qp,
        dqp: 0,
    };
    let mut at = slice.first;
    if pps.cabac {
        let states = start_states(slice.model, slice.qp);
        let from = slice.bits / 8;
        let r = &mut CabacReader::new(&payload[from..], states);
        loop {
            if at >= total {
                return Err(Bad("too many macroblocks"));
            }
            let near = pic.near(at, number);
            let mut now = Seen::NONE;
            let mut mb = Mb::new();
            let skip = slice.kind != Kind::I && reading.skip_cabac(r, &near, false);
            if skip {
                reading.dqp = 0;
            } else {
                reading.mb_cabac(r, &mut mb, &mut now, &near, sps.chroma)?;
            }
            reading.leave(&mb, &mut now);
            pic.seen[at] = now;
            mbs.push(mb);
            at += 1;
            if r.end(false) {
                break;
            }
            if r.at > payload.len() - from + 16 {
                return Err(Bad("bits ran out"));
            }
        }
        // The slice ends where the unit ends; zeros may follow it.
        let used = from + r.taken().div_ceil(8);
        if used > payload.len() || (!open && payload[used..].iter().any(|&b| b != 0)) {
            return Err(Bad("more follows the slice"));
        }
    } else {
        let r = &mut BitReader::new(payload);
        r.at = slice.bits;
        // Where the end is not known, a slice goes on to the end of its picture.
        let more = |r: &mut BitReader<'_>, at: usize| if open { at < total } else { r.more(false) };
        while more(r, at) {
            let run = if slice.kind == Kind::I {
                0
            } else {
                r.ue(0)? as usize
            };
            if at + run > total {
                return Err(Bad("too many macroblocks"));
            }
            for _ in 0..run {
                reading.dqp = 0;
                let mut now = Seen::NONE;
                let mb = Mb::new();
                reading.leave(&mb, &mut now);
                pic.seen[at] = now;
                mbs.push(mb);
                at += 1;
            }
            if run > 0 && !more(r, at) {
                break;
            }
            if at >= total {
                return Err(Bad("too many macroblocks"));
            }
            let near = pic.near(at, number);
            let mut now = Seen::NONE;
            let mut mb = Mb::new();
            reading.mb_cavlc(r, codes, &mut mb, &mut now, &near, sps.chroma)?;
            reading.leave(&mb, &mut now);
            pic.seen[at] = now;
            mbs.push(mb);
            at += 1;
        }
    }
    if mbs.is_empty() {
        return Err(Bad("empty slice"));
    }
    Ok(mbs)
}

/// Writes a slice macroblock by macroblock.
enum SliceWriter {
    Cabac(CabacWriter),
    Cavlc(BitWriter, u32),
}

impl SliceWriter {
    pub fn new(payload: &[u8], slice: &Slice, pps: &Pps) -> Self {
        if pps.cabac {
            Self::Cabac(CabacWriter::new(
                payload[..slice.bits / 8].to_vec(),
                start_states(slice.model, slice.qp),
            ))
        } else {
            Self::Cavlc(BitWriter::after(payload, slice.bits), 0)
        }
    }
    pub fn mb(
        &mut self,
        reading: &mut Reading<'_>,
        codes: &Codes,
        mb: &mut Mb,
        near: &Near,
        now: &mut Seen,
        chroma: u32,
        last: bool,
    ) -> Res<()> {
        let skip = mb.kind == SKIP;
        match self {
            Self::Cabac(w) => {
                if reading.slice.kind != Kind::I {
                    reading.skip_cabac(w, near, skip);
                }
                if skip {
                    reading.dqp = 0;
                } else {
                    reading.mb_cabac(w, mb, now, near, chroma)?;
                }
                w.end(last);
            }
            Self::Cavlc(w, run) => {
                if skip {
                    reading.dqp = 0;
                    *run += 1;
                    if last {
                        w.ue(*run)?;
                    }
                } else {
                    if reading.slice.kind != Kind::I {
                        w.ue(*run)?;
                        *run = 0;
                    }
                    reading.mb_cavlc(w, codes, mb, now, near, chroma)?;
                }
            }
        }
        reading.leave(mb, now);
        Ok(())
    }
    pub fn finish(self) -> Vec<u8> {
        match self {
            Self::Cabac(w) => w.finish(),
            Self::Cavlc(w, _) => w.stop(),
        }
    }
}
use crate::syntax::Near;

/// Write a slice from its macroblocks.
pub fn put_slice(
    payload: &[u8],
    slice: &Slice,
    sps: &Sps,
    pps: &Pps,
    codes: &Codes,
    pic: &mut Picture,
    number: u32,
    mbs: &mut [Mb],
) -> Res<Vec<u8>> {
    let mut w = SliceWriter::new(payload, slice, pps);
    let mut reading = Reading {
        slice,
        direct8: sps.direct8,
        t8: pps.t8,
        number,
        qp: slice.qp,
        dqp: 0,
    };
    let n = mbs.len();
    for (i, mb) in mbs.iter_mut().enumerate() {
        let at = slice.first + i;
        let near = pic.near(at, number);
        let mut now = Seen::NONE;
        w.mb(
            &mut reading,
            codes,
            mb,
            &near,
            &mut now,
            sps.chroma,
            i + 1 == n,
        )?;
        pic.seen[at] = now;
    }
    Ok(w.finish())
}

/// How the end of a slice in the file differs from the end the standard
/// gives it: a last bit that is one, and zero bytes after it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tail {
    pub odd: bool,
    pub zeros: usize,
}

/// Compare a unit with what was written again.
pub fn tail_of(unit: &[u8], again: &[u8]) -> Option<Tail> {
    let n = again.len();
    let (head, rest) = unit.split_at_checked(n)?;
    if n == 0 || head[..n - 1] != again[..n - 1] || rest.iter().any(|&b| b != 0) {
        return None;
    }
    let odd = head[n - 1] != again[n - 1];
    if odd && head[n - 1] != again[n - 1] | 1 {
        return None;
    }
    Some(Tail {
        odd,
        zeros: rest.len(),
    })
}

/// What stands before a unit in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behind {
    /// Its length, in four bytes: MP4, QuickTime, Matroska, FLV.
    Length,
    /// A start code: bare H.264, AVI, the slow films of some telephones.
    Code,
}

/// A unit that may be a slice, and where it starts. Behind a start code it
/// ends here or before.
pub struct Found<'a> {
    pub at: usize,
    pub nal: &'a [u8],
}

/// So many different parameter sets a film has at most.
const MOST_BOXES: usize = 64;

/// The parameter sets of a film: those of its `avcC` boxes; where it has none,
/// those of the same records without a name, or else those behind start codes.
///
/// Convenience: the parameter sets of an H.264 film, inside the crate.
pub(crate) fn sets_of(file: &[u8]) -> Sets {
    let mut sets = Sets::default();
    let mut from = 0;
    while let Some(k) = find(&file[from..], b"avcC") {
        from += k + 4;
        let _ = sets.take_box(&file[from..]);
    }
    if sets.boxes.is_empty() {
        // The profile stands in the record and again in the set behind it.
        let named = |b: &[u8]| {
            b[8] & 0x9F == 7 && b[0] == 1 && b[4] >= 0xFC && b[5] & 31 == 1 && b[1..4] == b[9..12]
        };
        for (i, _) in file.windows(12).enumerate().filter(|(_, b)| named(b)) {
            let _ = sets.take_box(&file[i..]);
        }
    }
    if sets.boxes.is_empty() {
        let mut i = stop(file, 0);
        while let Some(&head) = file.get(i + 3) {
            if file[i + 2] == 1 && matches!(head & 0x9F, 7 | 8) {
                let nal = &file[i + 3..stop(file, i + 3)];
                if let Ok(len) = u16::try_from(nal.len()) {
                    // As a box would hold it.
                    let len = len.to_be_bytes();
                    let _ = sets.take_box(&if head & 31 == 7 {
                        [&[1, 0, 0, 0, 0xFF, 0xE1], &len[..], nal, &[0]].concat()
                    } else {
                        [&[1, 0, 0, 0, 0xFF, 0xE0, 1], &len[..], nal].concat()
                    });
                }
            }
            i = stop(file, i + 1);
        }
    }
    sets
}

/// Where the next two zeros stand, from `i` on, that a byte below three
/// follows: no unit holds them. The end of the file where there are none.
pub(crate) fn stop(file: &[u8], mut i: usize) -> usize {
    while let Some(&b) = file.get(i + 2) {
        if b > 2 {
            i += 3;
        } else if file[i] == 0 && file[i + 1] == 0 {
            return i;
        } else {
            i += 1;
        }
    }
    file.len()
}

/// Walk over the units of a file and hand on what may be a slice. `one` gives
/// how many bytes of the unit it took.
pub fn walk<'a>(file: &'a [u8], behind: Behind, mut one: impl FnMut(Found<'a>) -> Option<usize>) {
    let slice = |head: u8| head & 0x80 == 0 && matches!(head & 31, 1 | 5);
    let mut i = 0;
    match behind {
        Behind::Length => {
            while i + 6 < file.len() {
                let len = [file[i], file[i + 1], file[i + 2], file[i + 3]];
                let nal = Some(u32::from_be_bytes(len) as usize)
                    .filter(|&n| n > 2 && slice(file[i + 4]))
                    .and_then(|n| file[i + 4..].get(..n));
                i += nal
                    .and_then(|nal| one(Found { at: i + 4, nal }))
                    .map_or(1, |n| 4 + n);
            }
        }
        Behind::Code => {
            i = stop(file, 0);
            while let Some(&head) = file.get(i + 3) {
                let mut next = i + 1;
                if file[i + 2] == 1 && slice(head) {
                    let nal = &file[i + 3..stop(file, i + 3)];
                    if nal.len() > 2 {
                        next = i + 3 + one(Found { at: i + 3, nal }).unwrap_or(0);
                    }
                }
                i = stop(file, next);
            }
        }
    }
}

fn find(b: &[u8], what: &[u8]) -> Option<usize> {
    b.windows(what.len()).position(|w| w == what)
}

/// The header of a slice; only the first bytes of the unit are looked at.
pub fn header(nal: &[u8], sets: &Sets) -> Res<(Slice, usize, usize)> {
    let few = unescape(&nal[1..nal.len().min(400)]);
    slice_header(&few, nal[0], &sets.sps, &sets.pps)
}

/// The header of a slice from its head: the unit's first byte and as many of
/// its payload's as the header takes, or more.
fn read_head(head: &[u8], sets: &Sets) -> Option<(Slice, usize, usize)> {
    let (&nal, body) = head.split_first()?;
    // Where nothing follows, the reader would take the last one for the end.
    let body = [&body[..body.len().min(399)], &[0x80; 8]].concat();
    slice_header(&body, nal, &sets.sps, &sets.pps).ok()
}

/// When pictures are shown, counted on over the whole film.
#[derive(Default, Clone)]
pub struct Clock {
    base: i64,
    high: i64,
    last: i64,
    most: i64,
    read: i64,
}

impl Clock {
    /// The time of the picture `slice` begins.
    pub fn next(&mut self, slice: &Slice, sps: &Sps) -> i64 {
        self.read += 1;
        if sps.poc_type != 0 {
            return self.read * 2;
        }
        let span = 1i64 << sps.poc_bits;
        let low = i64::from(slice.poc);
        if slice.idr {
            self.base = self.most + 2;
            (self.high, self.last) = (0, 0);
        } else if low < self.last && self.last - low >= span / 2 {
            self.high += span;
        } else if low > self.last && low - self.last > span / 2 {
            self.high -= span;
        }
        let time = self.base + self.high + low;
        if slice.is_ref {
            self.last = low;
        } else if low > self.last && low - self.last > span / 2 {
            // A picture shown before the turn of the count.
            self.high += span;
        } else if low < self.last && self.last - low >= span / 2 {
            self.high -= span;
        }
        self.most = self.most.max(time);
        time
    }
}

// --- the whole film ------------------------------------------------------------

/// What a payload of this kind begins with, by what stands before its slices.
const START: [(Behind, [u8; 2]); 2] = [(Behind::Length, [6, 1]), (Behind::Code, [6, 2])];
/// So many bytes of slices go in one piece: pieces are read beside each other.
const PIECE: usize = 2 << 20;

/// What a reader knows of a slice before its macroblocks.
struct Known {
    slice: Slice,
    sps: usize,
    pps: usize,
    /// Its head in what is not a slice.
    head: usize,
    count: usize,
    tail: Tail,
    time: i64,
    /// It begins a picture.
    turn: bool,
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    while v > 127 {
        out.push(v as u8 | 128);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn take_varint(b: &mut &[u8]) -> Option<usize> {
    let mut v = 0usize;
    for i in 0..5 {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        v |= usize::from(x & 127) << (7 * i);
        if x < 128 {
            return Some(v);
        }
    }
    None
}

pub(crate) fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (now, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(now)
}

/// Bytes of the unit a slice's header takes, with the byte before it.
const fn head_len(slice: &Slice) -> usize {
    1 + slice.bits.div_ceil(8)
}

/// Where a list of slices is cut: at pictures, after so many bytes.
pub(crate) fn cuts(turns: impl Iterator<Item = (bool, usize)>) -> Vec<usize> {
    let mut out = vec![0];
    let mut sum = 0;
    for (k, (turn, len)) in turns.enumerate() {
        if turn && sum >= PIECE {
            out.push(k);
            sum = 0;
        }
        sum += len;
    }
    out
}

/// The slices of a film from what is no slice: `told` says where they stood.
fn known(rest: &[u8], told: &[u8], count: usize, sets: &Sets) -> Option<Vec<Known>> {
    let mut told = told;
    let mut out: Vec<Known> = Vec::new();
    let mut at = 0usize;
    let mut clock = Clock::default();
    let mut more = Vec::new();
    let mut time = 0;
    for _ in 0..count {
        let gap = take_varint(&mut told)?;
        let tail = take_varint(&mut told)?;
        more.push(take_varint(&mut told)?);
        at = at.checked_add(gap)?;
        let few = rest.get(at..)?;
        let (slice, sps, pps) = read_head(few, sets)?;
        let len = head_len(&slice);
        if len > few.len() {
            return None;
        }
        let turn = slice.first == 0 || out.last().is_none_or(|l| slice.first <= l.slice.first);
        if turn {
            time = clock.next(&slice, &sets.sps[sps]);
        }
        out.push(Known {
            slice,
            sps,
            pps,
            head: at,
            count: 0,
            tail: Tail {
                odd: tail & 1 == 1,
                zeros: tail >> 1,
            },
            time,
            turn,
        });
        at += len;
    }
    if !told.is_empty() || at > rest.len() {
        return None;
    }
    // As many macroblocks as there are up to the next slice of the picture.
    for k in 0..out.len() {
        let next = out.get(k + 1).filter(|n| !n.turn).map(|n| n.slice.first);
        let s = &sets.sps[out[k].sps];
        let total = s.width * s.height;
        let first = out[k].slice.first;
        let count = if more[k] > 0 {
            more[k]
        } else {
            next.unwrap_or(total).checked_sub(first)?
        };
        if count == 0 || first + count > total {
            return None;
        }
        out[k].count = count;
    }
    Some(out)
}

/// Run a model over the slices of a piece. `each` gives the macroblocks of a
/// slice, or takes them.
fn piece<C: Coder>(
    c: &mut C,
    slices: &[Known],
    sets: &Sets,
    mut each: impl FnMut(&Known, &mut dyn FnMut(&mut Mb, usize) -> Res<()>) -> Res<()>,
) -> Res<()> {
    let mut model: Option<(usize, Model)> = None;
    for (n, k) in slices.iter().enumerate() {
        let s = &sets.sps[k.sps];
        match &mut model {
            Some((of, m)) if *of != k.sps => {
                m.resize(s.width, s.height, s.chroma);
                *of = k.sps;
                m.turn(k.time);
            }
            Some((_, m)) => {
                if k.turn {
                    m.turn(k.time);
                }
            }
            None => {
                let mut m = Model::new(s.width, s.height, s.chroma);
                m.turn(k.time);
                model = Some((k.sps, m));
            }
        }
        let Some((_, m)) = &mut model else {
            return Err(Bad("no model"));
        };
        let t8 = sets.pps[k.pps].t8;
        let mut qp = k.slice.qp;
        each(k, &mut |mb, i| {
            if i % 256 == 0 && c.dry() {
                return Err(Bad("codes"));
            }
            m.mb(
                c,
                mb,
                k.slice.first + i,
                n as u32 + 1,
                k.slice.kind,
                k.slice.refs,
                t8,
                s.direct8,
                &mut qp,
            )
        })?;
    }
    Ok(())
}

/// A film whose slices were found and give the same bytes again. Its pieces
/// are written beside each other, each by whoever is free.
///
/// Convenience: the pictures a slice is read against, inside the crate.
pub struct Old {
    behind: Behind,
    /// Everything that is no slice, and the heads of the slices.
    rest: Vec<u8>,
    told: Vec<u8>,
    sets: Sets,
    slices: Vec<Known>,
    /// Where the slices stand in the film.
    units: Vec<Range<usize>>,
    cuts: Vec<usize>,
}

impl Old {
    /// Look for the slices of a film. Nothing where there is none to open.
    #[must_use]
    pub fn new(content: &[u8]) -> Option<Self> {
        let sets = sets_of(content);
        if sets.sps.is_empty() || sets.pps.is_empty() {
            return None;
        }
        let film = |behind| Self::found(content, &sets, behind);
        film(Behind::Length).or_else(|| film(Behind::Code))
    }

    fn found(content: &[u8], sets: &Sets, behind: Behind) -> Option<Self> {
        let codes = Codes::new();
        // A length is written again from the slice, a start code stays.
        let before = if behind == Behind::Length { 4 } else { 0 };
        let mut pictures: Vec<Option<Picture>> = Vec::new();
        let mut rest = Vec::new();
        // The units and how many macroblocks each holds: they are read again
        // when they are written, for a long film has more than fit in memory.
        let mut units: Vec<Range<usize>> = Vec::new();
        let mut counts: Vec<usize> = Vec::new();
        let mut lens = Vec::new();
        let (mut end, mut number) = (0usize, 0u32);
        let mut last: Option<(usize, usize, usize)> = None;
        let mut more: Vec<usize> = Vec::new();
        // A film that stands still for hours has more macroblocks than bytes:
        // the plain machine is quicker there and just as short.
        let (mut blocks, mut bytes) = (0usize, 0usize);
        let still = |blocks: usize, bytes: usize| blocks > 4 * bytes + (1 << 20);
        walk(content, behind, |f| {
            if still(blocks, bytes) {
                return Some(f.nal.len());
            }
            let (slice, s, p) = header(f.nal, sets).ok()?;
            let payload = unescape(&f.nal[1..]);
            let (sps, pps) = (&sets.sps[s], &sets.pps[p]);
            pictures.resize_with(sets.sps.len(), || None);
            let pic =
                pictures[s].get_or_insert_with(|| Picture::new(sps.width, sps.height, sps.chroma));
            let mut take = |open| {
                number += 1;
                take_slice(&payload, &slice, sps, pps, &codes, pic, number, open).ok()
            };
            let mut one = match (take(false), behind) {
                // What follows a unit in an AVI says nothing of its end.
                (None, Behind::Code) => take(true)?,
                (one, _) => one?,
            };
            number += 1;
            blocks += one.len();
            bytes += f.nal.len();
            let again =
                put_slice(&payload, &slice, sps, pps, &codes, pic, number, &mut one).ok()?;
            // The unit as the reader makes it.
            let mut unit = vec![f.nal[0]];
            escape(&again, &mut unit);
            let nal = match behind {
                Behind::Length => f.nal,
                Behind::Code => f.nal.get(..unit.len())?,
            };
            let tail = tail_of(nal, &unit)?;
            let gap = &content[end..f.at - before];
            rest.extend_from_slice(gap);
            rest.push(f.nal[0]);
            rest.extend_from_slice(&payload[..slice.bits.div_ceil(8)]);
            if slice.bits % 8 != 0 {
                if let Some(b) = rest.last_mut() {
                    *b &= 0xFFu8 << (8 - slice.bits % 8);
                }
            }
            // The slice before had what is left of the picture, or up to here.
            if let Some((first, count, total)) = last {
                let turn = slice.first == 0 || slice.first <= first;
                let said = if turn { total } else { slice.first } - first;
                more.push(if said == count { 0 } else { count });
            }
            last = Some((slice.first, one.len(), sps.width * sps.height));
            lens.push((gap.len(), usize::from(tail.odd) | tail.zeros << 1));
            end = f.at + nal.len();
            units.push(f.at..end);
            counts.push(one.len());
            Some(nal.len())
        });
        let (first, count, total) = last?;
        if still(blocks, bytes) {
            return None;
        }
        more.push(if total - first == count { 0 } else { count });
        rest.extend_from_slice(&content[end..]);
        let mut told = Vec::new();
        for (l, more) in lens.iter().zip(&more) {
            put_varint(&mut told, l.0);
            put_varint(&mut told, l.1);
            put_varint(&mut told, *more);
        }
        // From here on only what the reader will have.
        let sets = sets_of(&rest);
        let slices = known(&rest, &told, units.len(), &sets)?;
        if slices.iter().zip(&counts).any(|(k, n)| k.count != *n) {
            return None;
        }
        let cuts = cuts(slices.iter().zip(&units).map(|(k, u)| (k.turn, u.len())));
        Some(Self {
            behind,
            rest,
            told,
            sets,
            slices,
            units,
            cuts,
        })
    }

    /// How many pieces there are.
    #[must_use]
    pub fn count(&self) -> usize {
        self.cuts.len()
    }

    /// The slices of piece `k`.
    fn range(&self, k: usize) -> std::ops::Range<usize> {
        let to = self.cuts.get(k + 1).copied().unwrap_or(self.slices.len());
        self.cuts.get(k).map_or(0..0, |&from| from..to)
    }

    /// All it takes to write piece `k`, for [`write_piece`] here or elsewhere.
    #[must_use]
    pub fn job(&self, content: &[u8], k: usize) -> Vec<u8> {
        let range = self.range(k);
        let units: Vec<&[u8]> = self.units[range.clone()]
            .iter()
            .map(|u| content.get(u.clone()).unwrap_or_default())
            .collect();
        job(&self.rest, &self.sets, &self.slices[range], &units)
    }

    /// The payload of the written pieces.
    #[must_use]
    pub fn finish(&self, pieces: &[Vec<u8>]) -> Option<Vec<u8>> {
        if pieces.len() != self.count() {
            return None;
        }
        let start = START.iter().find(|s| s.0 == self.behind)?;
        let mut out = start.1.to_vec();
        for n in [
            self.slices.len(),
            self.told.len(),
            self.rest.len(),
            pieces.len(),
        ] {
            put_varint(&mut out, n);
        }
        for (k, s) in pieces.iter().enumerate() {
            put_varint(&mut out, self.range(k).len());
            put_varint(&mut out, s.len());
        }
        out.extend_from_slice(&self.told);
        out.extend_from_slice(&self.rest);
        for s in pieces {
            out.extend_from_slice(s);
        }
        Some(out)
    }
}

/// A film to be written, H.264 or H.265.
pub enum Filming {
    Old(Old),
    New(hevc::Filming),
}

impl Filming {
    /// Look for the slices of a film. Nothing where there is none to open.
    #[must_use]
    pub fn new(content: &[u8]) -> Option<Self> {
        Old::new(content)
            .map(Self::Old)
            .or_else(|| hevc::Filming::new(content).map(Self::New))
    }

    /// How many pieces there are.
    #[must_use]
    pub fn count(&self) -> usize {
        match self {
            Self::Old(f) => f.count(),
            Self::New(f) => f.count(),
        }
    }

    /// All it takes to write piece `k`, for [`write_piece`] here or elsewhere.
    #[must_use]
    pub fn job(&self, content: &[u8], k: usize) -> Vec<u8> {
        match self {
            Self::Old(f) => f.job(content, k),
            Self::New(f) => f.job(content, k),
        }
    }

    /// The payload of the written pieces.
    #[must_use]
    pub fn finish(&self, pieces: &[Vec<u8>]) -> Option<Vec<u8>> {
        match self {
            Self::Old(f) => f.finish(pieces),
            Self::New(f) => f.finish(pieces),
        }
    }
}

/// A film to be read.
pub enum Showing {
    Old(OldBack),
    New(hevc::Showing),
}

impl Showing {
    /// Read the head of a payload of a film of `want` bytes.
    #[must_use]
    pub fn new(payload: &[u8], want: usize) -> Option<Self> {
        if hevc::is(payload) {
            hevc::Showing::new(payload, want).map(Self::New)
        } else {
            OldBack::new(payload, want).map(Self::Old)
        }
    }

    /// How many pieces there are.
    #[must_use]
    pub fn count(&self) -> usize {
        match self {
            Self::Old(f) => f.count(),
            Self::New(f) => f.count(),
        }
    }

    /// All it takes to read piece `k`, for [`read_piece`] here or elsewhere.
    #[must_use]
    pub fn job(&self, payload: &[u8], k: usize) -> Vec<u8> {
        match self {
            Self::Old(f) => f.job(payload, k),
            Self::New(f) => f.job(payload, k),
        }
    }

    /// The film of the read pieces.
    #[must_use]
    pub fn finish(&self, payload: &[u8], pieces: &[Vec<u8>]) -> Option<Vec<u8>> {
        match self {
            Self::Old(f) => f.finish(payload, pieces),
            Self::New(f) => f.finish(payload, pieces),
        }
    }
}

/// A film shorter, or nothing where there is no slice to open. Its bytes that
/// are no slices stand in the payload as they are.
#[must_use]
pub fn encode(content: &[u8], threads: usize) -> Option<Vec<u8>> {
    let film = Filming::new(content)?;
    let pieces = wide(film.count(), threads, |k| {
        write_piece(&film.job(content, k))
    });
    film.finish(&pieces.into_iter().collect::<Option<Vec<_>>>()?)
}

// --- one piece ------------------------------------------------------------------

/// What a piece's work takes: the boxes of the parameter sets, the slices as
/// far as they are known, their heads, and `bodies`: their bytes or, alone,
/// what codes them.
fn job(rest: &[u8], sets: &Sets, slices: &[Known], bodies: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let sets = sets.boxes();
    put_varint(&mut out, sets.len());
    out.extend_from_slice(&sets);
    put_varint(&mut out, slices.len());
    let first = slices.first().map_or(0, |s| s.time);
    for s in slices {
        put_varint(&mut out, head_len(&s.slice));
        put_varint(&mut out, s.count);
        put_varint(
            &mut out,
            usize::from(s.tail.odd) | usize::from(s.turn) << 1 | s.tail.zeros << 2,
        );
        out.extend_from_slice(&(s.time - first).to_le_bytes());
    }
    for s in slices {
        out.extend_from_slice(&rest[s.head..s.head + head_len(&s.slice)]);
    }
    for b in bodies {
        put_varint(&mut out, b.len());
        out.extend_from_slice(b);
    }
    out
}

/// A piece's work, taken from its bytes.
struct Work<'a> {
    sets: Sets,
    slices: Vec<Known>,
    /// The heads of the slices, one behind another.
    heads: &'a [u8],
    bodies: &'a [u8],
}

impl<'a> Work<'a> {
    fn new(mut b: &'a [u8]) -> Option<Self> {
        let sets = take_varint(&mut b)?;
        let sets = sets_of(take(&mut b, sets)?);
        let count = take_varint(&mut b).filter(|n| *n <= b.len())?;
        let mut told = Vec::with_capacity(count);
        let mut all = 0usize;
        for _ in 0..count {
            let (len, blocks, tail) = (
                take_varint(&mut b)?,
                take_varint(&mut b)?,
                take_varint(&mut b)?,
            );
            let time = i64::from_le_bytes(take(&mut b, 8)?.try_into().ok()?);
            told.push((all, len, blocks, tail, time));
            all = all.checked_add(len)?;
        }
        let heads = take(&mut b, all)?;
        let mut slices = Vec::with_capacity(count);
        for (head, len, blocks, tail, time) in told {
            let (slice, sps, pps) = read_head(&heads[head..head + len], &sets)?;
            let total = sets.sps[sps].width * sets.sps[sps].height;
            if head_len(&slice) != len || blocks == 0 || slice.first.checked_add(blocks)? > total {
                return None;
            }
            slices.push(Known {
                slice,
                sps,
                pps,
                head,
                count: blocks,
                tail: Tail {
                    odd: tail & 1 == 1,
                    zeros: tail >> 2,
                },
                time,
                turn: tail & 2 == 2,
            });
        }
        Some(Self {
            sets,
            slices,
            heads,
            bodies: b,
        })
    }
}

/// Write a piece: what [`Filming::job`] gave comes back as what codes it.
#[must_use]
pub fn write_piece(job: &[u8]) -> Option<Vec<u8>> {
    if job.first() == Some(&0) {
        return hevc::write_piece(job);
    }
    let mut work = Work::new(job)?;
    let codes = Codes::new();
    let mut w = Writer::new();
    let mut pictures: Vec<Option<Picture>> = work.sets.sps.iter().map(|_| None).collect();
    let mut number = 0;
    let bodies = &mut work.bodies;
    piece(&mut w, &work.slices, &work.sets, |k, one| {
        let nal = take_varint(bodies)
            .and_then(|n| take(bodies, n))
            .filter(|n| n.len() > 1)
            .ok_or(Bad("slices"))?;
        let (sps, pps) = (&work.sets.sps[k.sps], &work.sets.pps[k.pps]);
        let pic =
            pictures[k.sps].get_or_insert_with(|| Picture::new(sps.width, sps.height, sps.chroma));
        number += 1;
        let mut mbs = take_slice(
            &unescape(&nal[1..]),
            &k.slice,
            sps,
            pps,
            &codes,
            pic,
            number,
            false,
        )?;
        mbs.iter_mut()
            .enumerate()
            .try_for_each(|(i, mb)| one(mb, i))
    })
    .ok()?;
    Some(w.finish())
}

/// Read a piece: what [`Showing::job`] gave comes back as its slices, each
/// behind its length.
#[must_use]
pub fn read_piece(job: &[u8]) -> Option<Vec<u8>> {
    if job.first() == Some(&0) {
        return hevc::read_piece(job);
    }
    let mut work = Work::new(job)?;
    let codes = Codes::new();
    let stream = take_varint(&mut work.bodies).and_then(|n| take(&mut work.bodies, n))?;
    let mut r = Reader::new(stream);
    let mut pictures: Vec<Option<Picture>> = work.sets.sps.iter().map(|_| None).collect();
    let mut out = Vec::new();
    let mut number = 0;
    piece(&mut r, &work.slices, &work.sets, |k, one| {
        let (sps, pps) = (&work.sets.sps[k.sps], &work.sets.pps[k.pps]);
        let pic =
            pictures[k.sps].get_or_insert_with(|| Picture::new(sps.width, sps.height, sps.chroma));
        let head = &work.heads[k.head..k.head + head_len(&k.slice)];
        let mut w = SliceWriter::new(&head[1..], &k.slice, pps);
        number += 1;
        let mut reading = Reading {
            slice: &k.slice,
            direct8: sps.direct8,
            t8: pps.t8,
            number,
            qp: k.slice.qp,
            dqp: 0,
        };
        for i in 0..k.count {
            let mut mb = Mb::new();
            one(&mut mb, i)?;
            let near = pic.near(k.slice.first + i, number);
            let mut now = Seen::NONE;
            w.mb(
                &mut reading,
                &codes,
                &mut mb,
                &near,
                &mut now,
                sps.chroma,
                i + 1 == k.count,
            )?;
            pic.seen[k.slice.first + i] = now;
        }
        let from = out.len();
        out.extend_from_slice(&[0; 4]);
        out.push(head[0]);
        escape(&w.finish(), &mut out);
        if k.tail.odd {
            if let Some(b) = out.last_mut() {
                *b |= 1;
            }
        }
        if k.tail.zeros > 1 << 24 {
            return Err(Bad("a long tail"));
        }
        out.resize(out.len() + k.tail.zeros, 0);
        let len = (out.len() - from - 4) as u32;
        out[from..from + 4].copy_from_slice(&len.to_be_bytes());
        Ok(())
    })
    .ok()?;
    Some(out)
}

/// Whether a payload is one of [`encode`].
#[must_use]
pub fn is(payload: &[u8]) -> bool {
    START.iter().any(|s| payload.starts_with(&s.1)) || hevc::is(payload)
}

/// A film on its way back: its pieces are read beside each other, and one is
/// all it takes to begin to play.
///
/// Convenience: the pictures a slice is read against, inside the crate.
pub struct OldBack {
    want: usize,
    behind: Behind,
    /// Where what is no slice stands in the payload.
    rest: Range<usize>,
    sets: Sets,
    slices: Vec<Known>,
    /// The slices of every piece, and where what codes them stands.
    pieces: Vec<(Range<usize>, Range<usize>)>,
}

impl OldBack {
    /// Read the head of a payload of a film of `want` bytes.
    #[must_use]
    pub fn new(payload: &[u8], want: usize) -> Option<Self> {
        let (behind, mut b) = START
            .iter()
            .find_map(|s| Some((s.0, payload.strip_prefix(&s.1)?)))?;
        let count = take_varint(&mut b)?;
        let (told, len, pieces) = (
            take_varint(&mut b)?,
            take_varint(&mut b)?,
            take_varint(&mut b)?,
        );
        if count > want || pieces > count || len > want {
            return None;
        }
        let mut parts = Vec::new();
        for _ in 0..pieces {
            parts.push((take_varint(&mut b)?, take_varint(&mut b)?));
        }
        let told = take(&mut b, told)?;
        let from = payload.len() - b.len();
        let rest = take(&mut b, len)?;
        let place = from..from + len;
        let sets = sets_of(rest);
        let slices = known(rest, told, count, &sets)?;
        let mut pieces = Vec::new();
        let mut from = 0usize;
        for (n, len) in parts {
            let to = from.checked_add(n).filter(|&to| to <= count)?;
            let at = payload.len() - b.len();
            take(&mut b, len)?;
            pieces.push((from..to, at..at + len));
            from = to;
        }
        (from == count && b.is_empty()).then_some(Self {
            want,
            behind,
            rest: place,
            sets,
            slices,
            pieces,
        })
    }

    /// How many pieces there are.
    #[must_use]
    pub fn count(&self) -> usize {
        self.pieces.len()
    }

    /// All it takes to read piece `k`, for [`read_piece`] here or elsewhere.
    #[must_use]
    pub fn job(&self, payload: &[u8], k: usize) -> Vec<u8> {
        let Some((slices, stream)) = self.pieces.get(k).cloned() else {
            return Vec::new();
        };
        let body = payload.get(stream).unwrap_or_default();
        job(
            payload.get(self.rest.clone()).unwrap_or_default(),
            &self.sets,
            &self.slices[slices],
            &[body],
        )
    }

    /// The film of the read pieces.
    #[must_use]
    pub fn finish(&self, payload: &[u8], pieces: &[Vec<u8>]) -> Option<Vec<u8>> {
        let rest = payload.get(self.rest.clone())?;
        let mut out = Vec::with_capacity(self.want.min(1 << 28));
        let mut at = 0;
        if pieces.len() != self.count() {
            return None;
        }
        for ((range, _), units) in self.pieces.iter().zip(pieces) {
            let mut units = units.as_slice();
            for k in &self.slices[range.clone()] {
                out.extend_from_slice(rest.get(at..k.head)?);
                let len = take(&mut units, 4)?;
                if self.behind == Behind::Length {
                    out.extend_from_slice(len);
                }
                let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
                out.extend_from_slice(take(&mut units, len)?);
                at = k.head + head_len(&k.slice);
            }
            if !units.is_empty() || out.len() > self.want {
                return None;
            }
        }
        out.extend_from_slice(rest.get(at..)?);
        (out.len() == self.want).then_some(out)
    }
}

/// The film again. `want` is its length.
#[must_use]
pub fn decode(payload: &[u8], want: usize, threads: usize) -> Option<Vec<u8>> {
    let film = Showing::new(payload, want)?;
    let pieces = wide(film.count(), threads, |k| read_piece(&film.job(payload, k)));
    film.finish(payload, &pieces.into_iter().collect::<Option<Vec<_>>>()?)
}
