//! The syntax of a slice, clause 7.3: parameter sets, the slice header and
//! the macroblocks, in both entropy codings. The macroblock routines read
//! and write alike.

use crate::bits::{Bad, Bins, BitReader, Bits, Res};
use crate::tables::{CBP_INTER, CBP_INTRA, LAST8, RUN, SIG8, TOKEN, ZEROS, ZEROS_DC};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sps {
    pub id: u32,
    pub chroma: u32,
    pub frame_num_bits: u32,
    pub poc_type: u32,
    pub poc_bits: u32,
    pub poc_always_zero: bool,
    pub width: usize,
    pub height: usize,
    pub frames_only: bool,
    pub direct8: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pps {
    pub id: u32,
    pub sps: u32,
    pub cabac: bool,
    pub poc_present: bool,
    pub refs: [u32; 2],
    pub weighted: bool,
    pub weighted_b: u32,
    pub qp: i32,
    pub deblock: bool,
    pub redundant: bool,
    pub t8: bool,
}

fn scaling_list(r: &mut BitReader<'_>, n: usize) -> Res<()> {
    let (mut last, mut next) = (8i32, 8i32);
    for _ in 0..n {
        if next != 0 {
            next = (last + r.se(0)? + 256) & 255;
        }
        if next != 0 {
            last = next;
        }
    }
    Ok(())
}

pub fn sps(payload: &[u8]) -> Res<Sps> {
    let r = &mut BitReader::new(payload);
    let profile = r.u(8, 0)?;
    r.u(16, 0)?;
    let id = r.ue(0)?;
    let mut chroma = 1;
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma = r.ue(0)?;
        if chroma == 3 && r.flag(false)? {
            return Err(Bad("separate colour planes"));
        }
        if r.ue(0)? != 0 || r.ue(0)? != 0 {
            return Err(Bad("more than eight bits a sample"));
        }
        if r.flag(false)? {
            return Err(Bad("lossless transform bypass"));
        }
        if r.flag(false)? {
            for i in 0..if chroma == 3 { 12 } else { 8 } {
                if r.flag(false)? {
                    scaling_list(r, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    if !(1..=2).contains(&chroma) {
        return Err(Bad("chroma format"));
    }
    let frame_num_bits = r.ue(0)? + 4;
    let poc_type = r.ue(0)?;
    let (mut poc_bits, mut poc_always_zero) = (0, false);
    if poc_type == 0 {
        poc_bits = r.ue(0)? + 4;
    } else if poc_type == 1 {
        poc_always_zero = r.flag(false)?;
        r.se(0)?;
        r.se(0)?;
        for _ in 0..r.ue(0)?.min(255) {
            r.se(0)?;
        }
    }
    r.ue(0)?;
    r.flag(false)?;
    let width = r.ue(0)? as usize + 1;
    let units = r.ue(0)? as usize + 1;
    let frames_only = r.flag(false)?;
    if !frames_only {
        r.flag(false)?;
    }
    let direct8 = r.flag(false)?;
    let height = units * if frames_only { 1 } else { 2 };
    if frame_num_bits > 16 || poc_bits > 16 || width > 1024 || height > 1024 {
        return Err(Bad("parameter set"));
    }
    Ok(Sps {
        id,
        chroma,
        frame_num_bits,
        poc_type,
        poc_bits,
        poc_always_zero,
        width,
        height,
        frames_only,
        direct8,
    })
}

pub fn pps(payload: &[u8]) -> Res<Pps> {
    let r = &mut BitReader::new(payload);
    let id = r.ue(0)?;
    let sps = r.ue(0)?;
    let cabac = r.flag(false)?;
    let poc_present = r.flag(false)?;
    if r.ue(0)? != 0 {
        return Err(Bad("slice groups"));
    }
    let refs = [r.ue(0)? + 1, r.ue(0)? + 1];
    let weighted = r.flag(false)?;
    let weighted_b = r.u(2, 0)?;
    let qp = 26 + r.se(0)?;
    r.se(0)?;
    r.se(0)?;
    let deblock = r.flag(false)?;
    r.flag(false)?;
    let redundant = r.flag(false)?;
    let t8 = if r.more(false) { r.flag(false)? } else { false };
    if refs[0] > 32 || refs[1] > 32 {
        return Err(Bad("parameter set"));
    }
    Ok(Pps {
        id,
        sps,
        cabac,
        poc_present,
        refs,
        weighted,
        weighted_b,
        qp,
        deblock,
        redundant,
        t8,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    P,
    B,
    I,
}

/// What of a slice header the macroblocks need.
#[derive(Debug, Clone)]
pub struct Slice {
    pub first: usize,
    pub kind: Kind,
    pub refs: [u32; 2],
    pub qp: i32,
    pub model: usize,
    pub frame_num: u32,
    pub poc: u32,
    pub idr: bool,
    pub is_ref: bool,
    /// Bits of the header.
    pub bits: usize,
}

pub fn slice_header(
    payload: &[u8],
    nal: u8,
    spss: &[Sps],
    ppss: &[Pps],
) -> Res<(Slice, usize, usize)> {
    let r = &mut BitReader::new(payload);
    let (idr, is_ref) = (nal & 31 == 5, nal >> 5 & 3 != 0);
    let first = r.ue(0)? as usize;
    let kind = match r.ue(0)? % 5 {
        0 => Kind::P,
        1 => Kind::B,
        2 => Kind::I,
        _ => return Err(Bad("switching slice")),
    };
    let id = r.ue(0)?;
    let p = ppss
        .iter()
        .position(|p| p.id == id)
        .ok_or(Bad("no picture parameters"))?;
    let pps = &ppss[p];
    let s = spss
        .iter()
        .position(|s| s.id == pps.sps)
        .ok_or(Bad("no sequence parameters"))?;
    let sps = &spss[s];
    let frame_num = r.u(sps.frame_num_bits, 0)?;
    if !sps.frames_only {
        // Fields and mixed frames are not opened.
        return Err(Bad("interlaced"));
    }
    if idr {
        r.ue(0)?;
    }
    let mut poc = 0;
    if sps.poc_type == 0 {
        poc = r.u(sps.poc_bits, 0)?;
        if pps.poc_present {
            r.se(0)?;
        }
    } else if sps.poc_type == 1 && !sps.poc_always_zero {
        r.se(0)?;
        if pps.poc_present {
            r.se(0)?;
        }
    }
    if pps.redundant {
        r.ue(0)?;
    }
    if kind == Kind::B {
        r.flag(false)?;
    }
    let mut refs = pps.refs;
    if kind != Kind::I && r.flag(false)? {
        refs[0] = r.ue(0)?.min(63) + 1;
        if kind == Kind::B {
            refs[1] = r.ue(0)?.min(63) + 1;
        }
    }
    if refs[0] > 32 || refs[1] > 32 {
        return Err(Bad("reference count"));
    }
    let lists = match kind {
        Kind::I => 0,
        Kind::P => 1,
        Kind::B => 2,
    };
    for _ in 0..lists {
        if r.flag(false)? {
            loop {
                match r.ue(0)? {
                    0..=2 => r.ue(0)?,
                    3 => break,
                    _ => return Err(Bad("list change")),
                };
            }
        }
    }
    if (pps.weighted && kind == Kind::P) || (pps.weighted_b == 1 && kind == Kind::B) {
        r.ue(0)?;
        r.ue(0)?;
        for &n in &refs[..lists] {
            for _ in 0..n {
                if r.flag(false)? {
                    r.se(0)?;
                    r.se(0)?;
                }
                if r.flag(false)? {
                    for _ in 0..4 {
                        r.se(0)?;
                    }
                }
            }
        }
    }
    if is_ref {
        if idr {
            r.u(2, 0)?;
        } else if r.flag(false)? {
            loop {
                match r.ue(0)? {
                    0 => break,
                    1 | 2 | 4 | 6 => r.ue(0)?,
                    3 => {
                        r.ue(0)?;
                        r.ue(0)?
                    }
                    5 => 0,
                    _ => return Err(Bad("marking")),
                };
            }
        }
    }
    let model = if pps.cabac && kind != Kind::I {
        r.ue(0)? as usize + 1
    } else {
        0
    };
    let qp = pps.qp + r.se(0)?;
    if pps.deblock && r.ue(0)? != 1 {
        r.se(0)?;
        r.se(0)?;
    }
    if model > 3 || !(0..=51).contains(&qp) || first >= sps.width * sps.height {
        return Err(Bad("slice header"));
    }
    let mut bits = r.at;
    if pps.cabac {
        while bits & 7 != 0 {
            if r.u(1, 0)? != 1 {
                return Err(Bad("alignment"));
            }
            bits += 1;
        }
    }
    Ok((
        Slice {
            first,
            kind,
            refs,
            qp,
            model,
            frame_num,
            poc,
            idr,
            is_ref,
            bits,
        },
        s,
        p,
    ))
}

/// Luma places: block number to column and row in the macroblock.
pub const COL: [usize; 16] = [0, 1, 0, 1, 2, 3, 2, 3, 0, 1, 0, 1, 2, 3, 2, 3];
pub const ROW: [usize; 16] = [0, 0, 1, 1, 0, 0, 1, 1, 2, 2, 3, 3, 2, 2, 3, 3];

/// Kinds of macroblock.
pub const SKIP: u8 = 0;
pub const I4: u8 = 1;
pub const I8: u8 = 2;
pub const I16: u8 = 3;
pub const PCM: u8 = 4;
pub const INTER: u8 = 5;
pub const EIGHT: u8 = 6;
pub const DIRECT: u8 = 7;

/// Everything a macroblock says.
#[derive(Clone)]
pub struct Mb {
    pub kind: u8,
    /// The number of the type in its own table: I 0 to 25, P 0 to 4, B 0 to 22.
    pub ty: u8,
    pub sub: [u8; 4],
    pub refs: [[u8; 4]; 2],
    pub mvd: [[[i16; 2]; 16]; 2],
    /// 8: as predicted; else the remaining mode.
    pub mode: [u8; 16],
    pub cmode: u8,
    pub cbp: u8,
    pub t8: bool,
    pub dqp: i8,
    /// Luma: sixteen blocks of sixteen, or four of sixty-four, in scan order.
    pub luma: [i16; 256],
    pub dc: [i16; 16],
    pub cdc: [[i16; 8]; 2],
    /// Chroma: component, block, fifteen in scan order.
    pub cac: [[[i16; 16]; 8]; 2],
    pub pcm: Vec<u8>,
}

impl Mb {
    pub fn new() -> Self {
        Self {
            kind: SKIP,
            ty: 0,
            sub: [0; 4],
            refs: [[0; 4]; 2],
            mvd: [[[0; 2]; 16]; 2],
            mode: [8; 16],
            cmode: 0,
            cbp: 0,
            t8: false,
            dqp: 0,
            luma: [0; 256],
            dc: [0; 16],
            cdc: [[0; 8]; 2],
            cac: [[[0; 16]; 8]; 2],
            pcm: Vec::new(),
        }
    }
    pub fn clear(&mut self) {
        let pcm = std::mem::take(&mut self.pcm);
        *self = Self::new();
        self.pcm = pcm;
        self.pcm.clear();
    }
    pub const fn intra(&self) -> bool {
        matches!(self.kind, I4 | I8 | I16 | PCM)
    }
}

impl Default for Mb {
    fn default() -> Self {
        Self::new()
    }
}

/// What later macroblocks need of an earlier one.
#[derive(Clone, Copy)]
pub struct Seen {
    /// The slice it belongs to, 0 for none.
    pub slice: u32,
    pub kind: u8,
    pub cbp: u8,
    pub t8: bool,
    pub cmode: bool,
    /// Coded block flags: 0 to 15 luma by place, 16 luma DC, 17 and 18 chroma
    /// DC, 19 to 26 and 27 to 34 chroma AC.
    pub flags: u64,
    /// Coefficients of every block, by place.
    pub total: [u8; 32],
    pub mvd: [[[u8; 2]; 16]; 2],
    /// The reference is not the first, by list and quarter.
    pub far: [[bool; 4]; 2],
    pub qp: i8,
    pub dqp: i8,
}

impl Seen {
    pub const NONE: Self = Self {
        slice: 0,
        kind: SKIP,
        cbp: 0,
        t8: false,
        cmode: false,
        flags: 0,
        total: [0; 32],
        mvd: [[[0; 2]; 16]; 2],
        far: [[false; 4]; 2],
        qp: 0,
        dqp: 0,
    };
}

/// Prediction of the parts of an inter macroblock: which lists each uses.
/// Bit 0 the first list, bit 1 the second.
const B_PARTS: [(u8, [u8; 2]); 23] = [
    (0, [0, 0]),
    (1, [1, 0]),
    (1, [2, 0]),
    (1, [3, 0]),
    (2, [1, 1]),
    (3, [1, 1]),
    (2, [2, 2]),
    (3, [2, 2]),
    (2, [1, 2]),
    (3, [1, 2]),
    (2, [2, 1]),
    (3, [2, 1]),
    (2, [1, 3]),
    (3, [1, 3]),
    (2, [2, 3]),
    (3, [2, 3]),
    (2, [3, 1]),
    (3, [3, 1]),
    (2, [3, 2]),
    (3, [3, 2]),
    (2, [3, 3]),
    (3, [3, 3]),
    (4, [0, 0]),
];
/// Shape (1 whole, 2 two rows, 3 two columns) and lists of a B quarter.
const B_SUB: [(u8, u8); 13] = [
    (0, 0),
    (1, 1),
    (1, 2),
    (1, 3),
    (2, 1),
    (3, 1),
    (2, 2),
    (3, 2),
    (2, 3),
    (3, 3),
    (4, 1),
    (4, 2),
    (4, 3),
];

/// One part of a macroblock that has its own motion: first block column and
/// row, width and height in blocks, lists.
#[derive(Clone, Copy, Default)]
pub struct Part {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
    pub lists: u8,
}

/// The parts with motion of a macroblock, in order; and for whole parts the
/// quarters they start at.
pub fn parts(mb: &Mb, b: bool, out: &mut [Part; 16]) -> usize {
    let mut n = 0;
    let mut push = |x, y, w, h, lists| {
        out[n] = Part { x, y, w, h, lists };
        n += 1;
    };
    match mb.kind {
        INTER => {
            let (shape, lists) = if b {
                B_PARTS[usize::from(mb.ty.min(21))]
            } else {
                ([1, 2, 3][usize::from(mb.ty.min(2))], [1, 1])
            };
            match shape {
                1 => push(0, 0, 4, 4, lists[0]),
                2 => {
                    push(0, 0, 4, 2, lists[0]);
                    push(0, 2, 4, 2, lists[1]);
                }
                _ => {
                    push(0, 0, 2, 4, lists[0]);
                    push(2, 0, 2, 4, lists[1]);
                }
            }
        }
        EIGHT => {
            for q in 0..4 {
                let (x, y) = (2 * (q & 1), 2 * (q >> 1));
                let (shape, lists) = if b {
                    B_SUB[usize::from(mb.sub[q].min(12))]
                } else {
                    (mb.sub[q].min(3) + 1, 1)
                };
                match shape {
                    0 => {}
                    1 => push(x, y, 2, 2, lists),
                    2 => {
                        push(x, y, 2, 1, lists);
                        push(x, y + 1, 2, 1, lists);
                    }
                    3 => {
                        push(x, y, 1, 2, lists);
                        push(x + 1, y, 1, 2, lists);
                    }
                    _ => {
                        for k in 0..4 {
                            push(x + (k & 1), y + (k >> 1), 1, 1, lists);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    n
}

/// Which lists quarter `q` reads, and whether the machine itself derives it.
pub fn quarter(mb: &Mb, b: bool, q: usize) -> (u8, bool) {
    match mb.kind {
        INTER => {
            if !b {
                return (1, false);
            }
            let (shape, lists) = B_PARTS[usize::from(mb.ty.min(21))];
            let part = match shape {
                1 => 0,
                2 => q >> 1,
                _ => q & 1,
            };
            (lists[part], false)
        }
        EIGHT if b => {
            let s = B_SUB[usize::from(mb.sub[q].min(12))];
            (s.1, s.0 == 0)
        }
        EIGHT => (1, false),
        _ => (0, true),
    }
}

/// The quarters whose reference is written: the first of every part.
pub fn ref_places(mb: &Mb, b: bool) -> [bool; 4] {
    match mb.kind {
        INTER => {
            let shape = if b {
                B_PARTS[usize::from(mb.ty.min(21))].0
            } else {
                [1, 2, 3][usize::from(mb.ty.min(2))]
            };
            match shape {
                1 => [true, false, false, false],
                2 => [true, false, true, false],
                _ => [true, true, false, false],
            }
        }
        // P_8x8ref0 says that every reference is the first.
        EIGHT => [b || mb.ty != 4; 4],
        _ => [false; 4],
    }
}

/// The picture being read: what every macroblock left behind.
pub struct Picture {
    pub width: usize,
    pub height: usize,
    pub chroma: u32,
    pub seen: Vec<Seen>,
}

/// A slice being read or written.
pub struct Reading<'a> {
    pub slice: &'a Slice,
    pub direct8: bool,
    pub t8: bool,
    pub number: u32,
    pub qp: i32,
    pub dqp: i32,
}

/// Room for one macroblock's neighbours.
pub struct Near {
    pub left: Seen,
    pub up: Seen,
    pub has_left: bool,
    pub has_up: bool,
}

impl Picture {
    pub fn new(width: usize, height: usize, chroma: u32) -> Self {
        Self {
            width,
            height,
            chroma,
            seen: vec![Seen::NONE; width * height],
        }
    }
    #[inline]
    pub fn near(&self, at: usize, slice: u32) -> Near {
        let left = if !at.is_multiple_of(self.width) {
            self.seen[at - 1]
        } else {
            Seen::NONE
        };
        let up = if at >= self.width {
            self.seen[at - self.width]
        } else {
            Seen::NONE
        };
        Near {
            has_left: left.slice == slice,
            has_up: up.slice == slice,
            left,
            up,
        }
    }
}

/// Chroma blocks of one component.
pub const fn chroma_blocks(chroma: u32) -> usize {
    if chroma == 2 {
        8
    } else {
        4
    }
}

const fn i16_cbp(ty: u8) -> u8 {
    let k = (ty - 1) / 4;
    (k % 3) << 4 | if k >= 3 { 15 } else { 0 }
}

/// Give an intra macroblock its kind from the number of its type.
fn intra_kind(mb: &mut Mb) {
    mb.kind = match mb.ty {
        0 => I4,
        25 => PCM,
        t => {
            mb.cbp = i16_cbp(t);
            I16
        }
    };
}

impl Reading<'_> {
    /// Leave behind what later macroblocks need.
    pub fn leave(&mut self, mb: &Mb, now: &mut Seen) {
        now.slice = self.number;
        now.kind = mb.kind;
        now.t8 = mb.t8;
        now.cmode = mb.intra() && mb.kind != PCM && mb.cmode != 0;
        now.cbp = match mb.kind {
            SKIP => 0,
            PCM => 47,
            _ => mb.cbp,
        };
        if mb.kind == PCM {
            now.flags = u64::MAX;
            now.total = [16; 32];
        }
        now.qp = self.qp as i8;
        now.dqp = self.dqp as i8;
    }

    fn motion<B: FnMut(usize, usize, i32, i32) -> Res<i32>>(
        &self,
        mb: &mut Mb,
        now: &mut Seen,
        near: &Near,
        mut one: B,
    ) -> Res<()> {
        let b = self.slice.kind == Kind::B;
        let mut list = [Part::default(); 16];
        let n = parts(mb, b, &mut list);
        for l in 0..if b { 2 } else { 1 } {
            for p in &list[..n] {
                if p.lists >> l & 1 == 0 {
                    continue;
                }
                let at = p.y * 4 + p.x;
                let left = if p.x > 0 {
                    now.mvd[l][at - 1]
                } else if near.has_left {
                    near.left.mvd[l][at + 3]
                } else {
                    [0; 2]
                };
                let up = if p.y > 0 {
                    now.mvd[l][at - 4]
                } else if near.has_up {
                    near.up.mvd[l][at + 12]
                } else {
                    [0; 2]
                };
                let mut v = [0i16; 2];
                for c in 0..2 {
                    let around = i32::from(left[c]) + i32::from(up[c]);
                    let d = one(l, c, around, i32::from(mb.mvd[l][at][c]))?;
                    v[c] = i16::try_from(d).map_err(|_| Bad("motion"))?;
                }
                let size = [
                    v[0].unsigned_abs().min(120) as u8,
                    v[1].unsigned_abs().min(120) as u8,
                ];
                for y in p.y..p.y + p.h {
                    for x in p.x..p.x + p.w {
                        now.mvd[l][y * 4 + x] = size;
                    }
                }
                mb.mvd[l][at] = v;
            }
        }
        Ok(())
    }

    /// The quarters of a macroblock that names one reference for several.
    fn spread_refs(mb: &mut Mb, b: bool, l: usize) {
        if mb.kind == INTER {
            let p = ref_places(mb, b);
            if !p[1] {
                mb.refs[l][1] = mb.refs[l][0];
            }
            if !p[2] {
                mb.refs[l][2] = mb.refs[l][0];
            }
            if !p[3] {
                mb.refs[l][3] = if p[2] { mb.refs[l][2] } else { mb.refs[l][1] };
            }
        }
    }

    /// Whether an eight by eight transform may be named after the pattern.
    fn may_eight(&self, mb: &Mb) -> bool {
        let b = self.slice.kind == Kind::B;
        self.t8
            && mb.cbp & 15 != 0
            && match mb.kind {
                INTER => true,
                DIRECT => self.direct8,
                EIGHT => mb.sub.iter().all(|&s| {
                    if b {
                        if s == 0 {
                            self.direct8
                        } else {
                            s < 4
                        }
                    } else {
                        s == 0
                    }
                }),
                _ => false,
            }
    }

    fn next_qp(&mut self, dqp: i32) -> Res<()> {
        if !(-26..=25).contains(&dqp) {
            return Err(Bad("quantiser step"));
        }
        self.dqp = dqp;
        self.qp = (self.qp + dqp + 52) % 52;
        Ok(())
    }
}

// --- the arithmetic coded slice -------------------------------------------

impl Reading<'_> {
    pub fn skip_cabac<B: Bins>(&mut self, b: &mut B, near: &Near, v: bool) -> bool {
        let c = usize::from(near.has_left && near.left.kind != SKIP)
            + usize::from(near.has_up && near.up.kind != SKIP);
        b.bin(if self.slice.kind == Kind::B { 24 } else { 11 } + c, v)
    }

    fn intra_type<B: Bins>(b: &mut B, base: usize, first: usize, alone: bool, ty: u8) -> u8 {
        // `alone`: in an I slice, where the bins have contexts of their own.
        if !b.bin(first, ty != 0) {
            return 0;
        }
        if b.end(ty == 25) {
            return 25;
        }
        let k = ty.wrapping_sub(1).min(23);
        let s = base + if alone { 2 } else { 0 };
        let i = usize::from(alone);
        let luma = b.bin(s + 1, k >= 12);
        let c = k / 4 % 3;
        let mut chroma = 0;
        if b.bin(s + 2, c != 0) {
            chroma = 1 + u8::from(b.bin(s + 2 + i, c == 2));
        }
        let hi = b.bin(s + 3 + i, k & 2 != 0);
        let lo = b.bin(s + 3 + 2 * i, k & 1 != 0);
        1 + 12 * u8::from(luma) + 4 * chroma + 2 * u8::from(hi) + u8::from(lo)
    }

    fn type_cabac<B: Bins>(&self, b: &mut B, mb: &mut Mb, near: &Near) {
        let was_intra = mb.intra();
        match self.slice.kind {
            Kind::I => {
                let c = usize::from(near.has_left && !matches!(near.left.kind, I4 | I8))
                    + usize::from(near.has_up && !matches!(near.up.kind, I4 | I8));
                mb.ty = Self::intra_type(b, 3, 3 + c, true, mb.ty);
                intra_kind(mb);
            }
            Kind::P => {
                if b.bin(14, was_intra) {
                    mb.ty = Self::intra_type(b, 17, 17, false, mb.ty);
                    intra_kind(mb);
                } else {
                    let t = mb.ty;
                    mb.ty = if b.bin(15, t == 1 || t == 2) {
                        2 - u8::from(b.bin(17, t == 1))
                    } else {
                        3 * u8::from(b.bin(16, t == 3))
                    };
                    mb.kind = if mb.ty == 3 { EIGHT } else { INTER };
                }
            }
            Kind::B => {
                let other =
                    |has: bool, s: &Seen| usize::from(has && !matches!(s.kind, SKIP | DIRECT));
                let c = other(near.has_left, &near.left) + other(near.has_up, &near.up);
                // The bins after "not direct": 0, then four to say which.
                let t = if was_intra { 13 } else { mb.ty };
                if !b.bin(27 + c, was_intra || t != 0) {
                    mb.ty = 0;
                    mb.kind = DIRECT;
                    return;
                }
                if !b.bin(30, was_intra || t > 2) {
                    mb.ty = 1 + u8::from(b.bin(32, t == 2));
                    mb.kind = INTER;
                    return;
                }
                // Types 3 to 22 as the standard's strings of four or five bins.
                let (four, fifth) = if was_intra {
                    (13, 0)
                } else {
                    match t {
                        3..=10 => (t - 3, 0),
                        11 => (14, 0),
                        22 => (15, 0),
                        _ => ((t + 4) >> 1, (t + 4) & 1),
                    }
                };
                let mut v = u8::from(b.bin(31, four >> 3 & 1 == 1)) << 3;
                v |= u8::from(b.bin(32, four >> 2 & 1 == 1)) << 2;
                v |= u8::from(b.bin(32, four >> 1 & 1 == 1)) << 1;
                v |= u8::from(b.bin(32, four & 1 == 1));
                match v {
                    0..=7 => mb.ty = v + 3,
                    13 => {
                        let ty = if was_intra { mb.ty } else { 0 };
                        mb.ty = Self::intra_type(b, 32, 32, false, ty);
                        intra_kind(mb);
                        return;
                    }
                    14 => mb.ty = 11,
                    15 => {
                        mb.ty = 22;
                        mb.kind = EIGHT;
                        return;
                    }
                    _ => mb.ty = (v << 1 | u8::from(b.bin(32, fifth == 1))) - 4,
                }
                mb.kind = INTER;
            }
        }
    }

    fn sub_cabac<B: Bins>(&self, b: &mut B, t: u8) -> u8 {
        if self.slice.kind == Kind::P {
            if b.bin(21, t == 0) {
                return 0;
            }
            if !b.bin(22, t != 1) {
                return 1;
            }
            return if b.bin(23, t == 2) { 2 } else { 3 };
        }
        if !b.bin(36, t != 0) {
            return 0;
        }
        if !b.bin(37, t > 2) {
            return 1 + u8::from(b.bin(39, t == 2));
        }
        let mut base = 3;
        if b.bin(38, t > 6) {
            if b.bin(39, t > 10) {
                return 11 + u8::from(b.bin(39, t == 12));
            }
            base = 7;
        }
        let k = t.wrapping_sub(base) & 3;
        let hi = u8::from(b.bin(39, k >> 1 == 1));
        let lo = u8::from(b.bin(39, k & 1 == 1));
        base + 2 * hi + lo
    }

    /// One macroblock after its skip flag.
    pub fn mb_cabac<B: Bins>(
        &mut self,
        b: &mut B,
        mb: &mut Mb,
        now: &mut Seen,
        near: &Near,
        chroma: u32,
    ) -> Res<()> {
        let bs = self.slice.kind == Kind::B;
        let was_t8 = mb.t8;
        let was_cbp = mb.cbp;
        self.type_cabac(b, mb, near);
        if mb.kind == PCM {
            mb.pcm.resize(256 + 2 * 16 * chroma_blocks(chroma), 0);
            b.plain(&mut mb.pcm)?;
            self.dqp = 0;
            return Ok(());
        }
        let t8_ctx = 399
            + usize::from(near.has_left && near.left.t8)
            + usize::from(near.has_up && near.up.t8);
        mb.t8 = false;
        if mb.intra() {
            if mb.kind == I4 && self.t8 && b.bin(t8_ctx, was_t8) {
                mb.t8 = true;
                mb.kind = I8;
            }
            let n = match mb.kind {
                I4 => 16,
                I8 => 4,
                _ => 0,
            };
            for m in &mut mb.mode[..n] {
                if b.bin(68, *m == 8) {
                    *m = 8;
                } else {
                    let v = *m;
                    *m = u8::from(b.bin(69, v & 1 == 1))
                        | u8::from(b.bin(69, v >> 1 & 1 == 1)) << 1
                        | u8::from(b.bin(69, v >> 2 & 1 == 1)) << 2;
                }
            }
            let c = usize::from(near.has_left && near.left.cmode)
                + usize::from(near.has_up && near.up.cmode);
            let m = mb.cmode;
            mb.cmode = if !b.bin(64 + c, m > 0) {
                0
            } else if !b.bin(67, m > 1) {
                1
            } else if !b.bin(67, m > 2) {
                2
            } else {
                3
            };
        } else {
            if mb.kind == EIGHT {
                for q in 0..4 {
                    mb.sub[q] = self.sub_cabac(b, mb.sub[q]);
                }
            }
            for l in 0..if bs { 2 } else { 1 } {
                let named = ref_places(mb, bs);
                for q in 0..4 {
                    let (lists, _) = quarter(mb, bs, q);
                    if named[q] && lists >> l & 1 == 1 && self.slice.refs[l] > 1 {
                        let left = if q & 1 == 1 {
                            now.far[l][q - 1]
                        } else {
                            near.has_left && near.left.far[l][q + 1]
                        };
                        let up = if q > 1 {
                            now.far[l][q - 2]
                        } else {
                            near.has_up && near.up.far[l][q + 2]
                        };
                        let mut c = usize::from(left) + 2 * usize::from(up);
                        let (v, mut r) = (mb.refs[l][q], 0u8);
                        while b.bin(54 + c, v > r) {
                            r += 1;
                            c = (c >> 2) + 4;
                            if u32::from(r) >= self.slice.refs[l] {
                                return Err(Bad("reference"));
                            }
                        }
                        mb.refs[l][q] = r;
                        Self::spread_refs(mb, bs, l);
                    }
                    let (lists, _) = quarter(mb, bs, q);
                    now.far[l][q] = lists >> l & 1 == 1 && mb.refs[l][q] > 0;
                    if mb.kind == INTER {
                        for k in 0..4 {
                            let (lists, _) = quarter(mb, bs, k);
                            now.far[l][k] =
                                lists >> l & 1 == 1 && mb.refs[l][k] > 0 && self.slice.refs[l] > 1;
                        }
                    }
                }
            }
            self.motion(mb, now, near, |_, c, around, v| {
                let base = 40 + 7 * c;
                let c = usize::from(around > 2) + usize::from(around > 32);
                let size = v.unsigned_abs();
                if !b.bin(base + c, size > 0) {
                    return Ok(0);
                }
                let (mut n, mut c) = (1u32, base + 3);
                while n < 9 && b.bin(c, size > n) {
                    if n < 4 {
                        c += 1;
                    }
                    n += 1;
                }
                if n == 9 {
                    let mut k = 3u32;
                    while b.bypass(size >= n + (1 << k)) {
                        n += 1 << k;
                        k += 1;
                        if k > 16 {
                            return Err(Bad("motion"));
                        }
                    }
                    let rest = size.wrapping_sub(n);
                    for i in (0..k).rev() {
                        n += u32::from(b.bypass(rest >> i & 1 == 1)) << i;
                    }
                }
                Ok(if b.bypass(v < 0) {
                    -(n as i32)
                } else {
                    n as i32
                })
            })?;
        }
        if mb.kind != I16 {
            let l = if near.has_left { near.left.cbp } else { 15 };
            let u = if near.has_up { near.up.cbp } else { 15 };
            let zero = |v: u8, k: u8| usize::from(v >> k & 1 == 0);
            let w = was_cbp;
            let mut p = u8::from(b.bin(73 + zero(l, 1) + 2 * zero(u, 2), w & 1 != 0));
            p |= u8::from(b.bin(73 + zero(p, 0) + 2 * zero(u, 3), w & 2 != 0)) << 1;
            p |= u8::from(b.bin(73 + zero(l, 3) + 2 * zero(p, 0), w & 4 != 0)) << 2;
            p |= u8::from(b.bin(73 + zero(p, 2) + 2 * zero(p, 1), w & 8 != 0)) << 3;
            let cl = if near.has_left { near.left.cbp >> 4 } else { 0 };
            let cu = if near.has_up { near.up.cbp >> 4 } else { 0 };
            if b.bin(
                77 + usize::from(cl > 0) + 2 * usize::from(cu > 0),
                w >> 4 != 0,
            ) {
                p |= 16
                    << u8::from(b.bin(
                        81 + usize::from(cl == 2) + 2 * usize::from(cu == 2),
                        w >> 4 == 2,
                    ));
            }
            mb.cbp = p;
            if self.may_eight(mb) {
                mb.t8 = b.bin(t8_ctx, was_t8);
            }
        }
        if mb.cbp == 0 && mb.kind != I16 {
            self.dqp = 0;
            return Ok(());
        }
        let v = i32::from(mb.dqp);
        let k = if v > 0 { 2 * v - 1 } else { -2 * v };
        let mut n = 0;
        if b.bin(60 + usize::from(self.dqp != 0), k > 0) {
            n = 1;
            let mut c = 62;
            while b.bin(c, k > n) {
                c = 63;
                n += 1;
                if n > 104 {
                    return Err(Bad("quantiser step"));
                }
            }
        }
        let v = if n & 1 == 1 { (n + 1) / 2 } else { -(n / 2) };
        self.next_qp(v)?;
        mb.dqp = v as i8;
        self.residual_cabac(b, mb, now, near, chroma)
    }

    fn residual_cabac<B: Bins>(
        &self,
        b: &mut B,
        mb: &mut Mb,
        now: &mut Seen,
        near: &Near,
        chroma: u32,
    ) -> Res<()> {
        let intra = mb.intra();
        let flag =
            |s: &Seen, has: bool, bit: usize| if has { s.flags >> bit & 1 == 1 } else { intra };
        let dc_flag = |s: &Seen, has: bool| {
            if has {
                (s.kind == I16 || s.kind == PCM) && s.flags >> 16 & 1 == 1
            } else {
                true
            }
        };
        if mb.kind == I16 {
            let c = usize::from(dc_flag(&near.left, near.has_left))
                + 2 * usize::from(dc_flag(&near.up, near.has_up));
            if block_cabac(b, 0, Some(85 + c), &mut mb.dc)? > 0 {
                now.flags |= 1 << 16;
            }
        }
        for q in 0..4 {
            if mb.cbp >> q & 1 == 0 {
                continue;
            }
            if mb.t8 {
                let block = &mut mb.luma[q * 64..q * 64 + 64];
                let n = block_cabac(b, 5, None, block)?;
                for k in 0..4 {
                    let at = ROW[q * 4 + k] * 4 + COL[q * 4 + k];
                    now.flags |= 1 << at;
                    now.total[at] = n as u8;
                }
                continue;
            }
            for k in q * 4..q * 4 + 4 {
                let (x, y) = (COL[k], ROW[k]);
                let at = y * 4 + x;
                let l = if x > 0 {
                    now.flags >> (at - 1) & 1 == 1
                } else {
                    flag(&near.left, near.has_left, at + 3)
                };
                let u = if y > 0 {
                    now.flags >> (at - 4) & 1 == 1
                } else {
                    flag(&near.up, near.has_up, at + 12)
                };
                let c = usize::from(l) + 2 * usize::from(u);
                let block = &mut mb.luma[k * 16..k * 16 + 16];
                let n = if mb.kind == I16 {
                    block_cabac(b, 1, Some(89 + c), &mut block[..15])?
                } else {
                    block_cabac(b, 2, Some(93 + c), block)?
                };
                now.total[at] = n as u8;
                now.flags |= u64::from(n > 0) << at;
            }
        }
        if mb.cbp >> 4 == 0 {
            return Ok(());
        }
        let blocks = chroma_blocks(chroma);
        for i in 0..2 {
            let c = usize::from(flag(&near.left, near.has_left, 17 + i))
                + 2 * usize::from(flag(&near.up, near.has_up, 17 + i));
            if block_cabac(b, 3, Some(97 + c), &mut mb.cdc[i][..blocks])? > 0 {
                now.flags |= 1 << (17 + i);
            }
        }
        if mb.cbp >> 4 == 2 {
            for i in 0..2 {
                let base = 19 + 8 * i;
                for k in 0..blocks {
                    let l = if k & 1 == 1 {
                        now.flags >> (base + k - 1) & 1 == 1
                    } else {
                        flag(&near.left, near.has_left, base + k + 1)
                    };
                    let u = if k > 1 {
                        now.flags >> (base + k - 2) & 1 == 1
                    } else {
                        flag(&near.up, near.has_up, base + blocks - 2 + k)
                    };
                    let c = usize::from(l) + 2 * usize::from(u);
                    let n = block_cabac(b, 4, Some(101 + c), &mut mb.cac[i][k][..15])?;
                    now.total[16 + 8 * i + k] = n as u8;
                    now.flags |= u64::from(n > 0) << (base + k);
                }
            }
        }
        Ok(())
    }
}

const SIG_AT: [usize; 6] = [105, 120, 134, 149, 152, 402];
const LAST_AT: [usize; 6] = [166, 181, 195, 210, 213, 417];
const ABS_AT: [usize; 6] = [227, 237, 247, 257, 266, 426];

/// One block of coefficients. Returns how many are not zero.
fn block_cabac<B: Bins>(
    b: &mut B,
    cat: usize,
    flag: Option<usize>,
    block: &mut [i16],
) -> Res<usize> {
    let len = block.len();
    // A writer needs the last place; a reader finds zeros and does not care.
    let last = block.iter().rposition(|&c| c != 0);
    if let Some(ctx) = flag {
        if !b.bin(ctx, last.is_some()) {
            return Ok(0);
        }
    }
    let last = last.unwrap_or(0);
    let mut at = [0u8; 64];
    let mut n = 0;
    let mut i = 0;
    while i + 1 < len {
        let (s, l) = match cat {
            3 => {
                let k = (i / (len / 4)).min(2);
                (k, k)
            }
            5 => (usize::from(SIG8[i]), usize::from(LAST8[i])),
            _ => (i, i),
        };
        if b.bin(SIG_AT[cat] + s, block[i] != 0) {
            at[n] = i as u8;
            n += 1;
            if b.bin(LAST_AT[cat] + l, i == last) {
                break;
            }
        }
        i += 1;
    }
    if i + 1 == len {
        at[n] = i as u8;
        n += 1;
    }
    let (mut ones, mut more) = (0usize, 0usize);
    let most = if cat == 3 { 3 } else { 4 };
    for &i in at[..n].iter().rev() {
        let v = i32::from(block[usize::from(i)]);
        let size = v.unsigned_abs();
        let first = ABS_AT[cat] + if more > 0 { 0 } else { (1 + ones).min(4) };
        let mut k = 1u32;
        if b.bin(first, size > 1) {
            k = 2;
            let c = ABS_AT[cat] + 5 + more.min(most);
            while k < 15 && b.bin(c, size > k) {
                k += 1;
            }
            if k == 15 {
                let mut e = 0u32;
                while b.bypass(size >= k + (1 << e)) {
                    k += 1 << e;
                    e += 1;
                    if e > 15 {
                        return Err(Bad("level"));
                    }
                }
                let rest = size.wrapping_sub(k);
                for j in (0..e).rev() {
                    k += u32::from(b.bypass(rest >> j & 1 == 1)) << j;
                }
            }
            more += 1;
        } else {
            ones += 1;
        }
        let k = i16::try_from(k).map_err(|_| Bad("level"))?;
        block[usize::from(i)] = if b.bypass(v < 0) { -k } else { k };
    }
    Ok(n)
}

// --- the variable length coded slice ----------------------------------------

/// Codes read by their first sixteen bits: value and length.
pub struct Codes {
    token: [Vec<u16>; 5],
    zeros: Vec<[u16; 512]>,
    zeros_dc: [[u8; 8]; 3],
}

impl Codes {
    pub fn new() -> Self {
        let fill = |list: &[(u32, u32, u16)], bits: u32| {
            let mut t = vec![0u16; 1 << bits];
            for &(code, n, v) in list {
                let from = (code << (bits - n)) as usize;
                for e in &mut t[from..from + (1 << (bits - n))] {
                    *e = v << 5 | n as u16;
                }
            }
            t
        };
        let token = std::array::from_fn(|c| {
            let mut list = Vec::new();
            for total in 0..17usize {
                for ones in 0..4usize {
                    let e = (c * 17 + total) * 8 + ones * 2;
                    if TOKEN[e + 1] > 0 {
                        list.push((
                            u32::from(TOKEN[e]),
                            u32::from(TOKEN[e + 1]),
                            (total << 2 | ones) as u16,
                        ));
                    }
                }
            }
            fill(&list, 16)
        });
        let zeros = (0..16usize)
            .map(|n| {
                let list: Vec<_> = (0..16usize)
                    .filter(|z| ZEROS[n * 32 + z * 2 + 1] > 0)
                    .map(|z| {
                        (
                            u32::from(ZEROS[n * 32 + z * 2]),
                            u32::from(ZEROS[n * 32 + z * 2 + 1]),
                            z as u16,
                        )
                    })
                    .collect();
                let t = fill(&list, 9);
                std::array::from_fn(|i| t[i])
            })
            .collect();
        let zeros_dc = std::array::from_fn(|n| {
            let list: Vec<_> = (0..4usize)
                .filter(|z| ZEROS_DC[(n + 1) * 8 + z * 2 + 1] > 0)
                .map(|z| {
                    (
                        u32::from(ZEROS_DC[(n + 1) * 8 + z * 2]),
                        u32::from(ZEROS_DC[(n + 1) * 8 + z * 2 + 1]),
                        z as u16,
                    )
                })
                .collect();
            let t = fill(&list, 3);
            std::array::from_fn(|i| ((t[i] >> 5) << 4 | t[i] & 15) as u8)
        });
        Self {
            token,
            zeros,
            zeros_dc,
        }
    }
}

impl Default for Codes {
    fn default() -> Self {
        Self::new()
    }
}

/// Count, zeros and runs of a block of at most sixteen. `nc`: 0 to 16 the
/// neighbours' mean, 17 chroma DC. Returns how many are not zero.
fn block_cavlc<B: Bits>(b: &mut B, codes: &Codes, nc: usize, block: &mut [i16]) -> Res<usize> {
    let len = block.len();
    let class = match nc {
        0..=1 => 0,
        2..=3 => 1,
        4..=7 => 2,
        8..=16 => 3,
        _ => 4,
    };
    let mut at = [0u8; 16];
    let mut level = [0i32; 16];
    let (mut n, mut ones);
    if B::READS {
        let e = codes.token[class][b.peek16() as usize & 65_535];
        if e == 0 {
            return Err(Bad("coefficient token"));
        }
        b.code(0, u32::from(e & 31))?;
        n = usize::from(e >> 7);
        ones = usize::from(e >> 5 & 3);
    } else {
        n = 0;
        ones = 0;
        let mut run = true;
        for i in (0..len).rev() {
            let v = i32::from(block[i]);
            if v != 0 {
                at[n] = i as u8;
                level[n] = v;
                if run && ones < 3 && v.abs() == 1 {
                    ones += 1;
                } else {
                    run = false;
                }
                n += 1;
            }
        }
        let e = (class * 17 + n) * 8 + ones * 2;
        if TOKEN[e + 1] == 0 {
            return Err(Bad("coefficient token"));
        }
        b.code(u32::from(TOKEN[e]), u32::from(TOKEN[e + 1]))?;
    }
    if n == 0 {
        return Ok(0);
    }
    if n > len {
        return Err(Bad("coefficients"));
    }
    let mut suffix = u32::from(n > 10 && ones < 3);
    for i in 0..n {
        if i < ones {
            let neg = b.flag(level[i] < 0)?;
            level[i] = if neg { -1 } else { 1 };
            continue;
        }
        let v = level[i];
        let mut code;
        let (mut prefix, mut size, mut rest) = (0u32, suffix, 0u32);
        if !B::READS {
            code = if v > 0 {
                2 * v as u32 - 2
            } else {
                (-2 * v) as u32 - 1
            };
            if i == ones && ones < 3 {
                code -= 2;
            }
            if suffix == 0 {
                if code < 14 {
                    prefix = code;
                } else if code < 30 {
                    (prefix, size, rest) = (14, 4, code - 14);
                } else {
                    code -= 30;
                    prefix = 15;
                    size = 12;
                    rest = code;
                }
            } else if code < 15 << suffix {
                prefix = code >> suffix;
                rest = code & ((1 << suffix) - 1);
            } else {
                code -= 15 << suffix;
                prefix = 15;
                size = 12;
                rest = code;
            }
            // Longer escapes, each a bit longer than the one before.
            while prefix >= 15 && rest >= 1 << size {
                rest -= 1 << size;
                prefix += 1;
                size += 1;
                if prefix > 24 {
                    return Err(Bad("level"));
                }
            }
        }
        // The prefix is unary.
        if B::READS {
            let mut w = b.peek16();
            let mut z = 0;
            while w == 0 {
                b.code(0, 16)?;
                z += 16;
                w = b.peek16();
                if z > 16 {
                    return Err(Bad("level"));
                }
            }
            let k = w.leading_zeros() - 16;
            b.code(0, k + 1)?;
            prefix = z + k;
            if prefix > 24 {
                return Err(Bad("level"));
            }
        } else {
            let mut z = prefix;
            while z > 15 {
                b.code(0, 16)?;
                z -= 16;
            }
            b.code(1, z + 1)?;
        }
        if B::READS {
            size = if prefix == 14 && suffix == 0 {
                4
            } else if prefix >= 15 {
                prefix - 3
            } else {
                suffix
            };
        }
        rest = b.u(size, rest)?;
        if B::READS {
            code = (prefix.min(15) << suffix) + rest;
            if prefix >= 15 && suffix == 0 {
                code += 15;
            }
            if prefix >= 16 {
                code += (1 << (prefix - 3)) - 4096;
            }
            if i == ones && ones < 3 {
                code += 2;
            }
            level[i] = if code & 1 == 0 {
                (code as i32 + 2) >> 1
            } else {
                (-(code as i32) - 1) >> 1
            };
        }
        if suffix == 0 {
            suffix = 1;
        }
        if level[i].unsigned_abs() > 3 << (suffix - 1) && suffix < 6 {
            suffix += 1;
        }
    }
    let mut zeros = 0usize;
    if n < len {
        let have = usize::from(at[0]) + 1 - if B::READS { 1 } else { n };
        if class == 4 {
            if B::READS {
                let e = codes.zeros_dc[n - 1][(b.peek16() >> 13) as usize & 7];
                if e == 0 {
                    return Err(Bad("zeros"));
                }
                b.code(0, u32::from(e & 15))?;
                zeros = usize::from(e >> 4);
            } else {
                zeros = have;
                let e = n * 8 + zeros * 2;
                b.code(u32::from(ZEROS_DC[e]), u32::from(ZEROS_DC[e + 1]))?;
            }
        } else if B::READS {
            let e = codes.zeros[n][(b.peek16() >> 7) as usize & 511];
            if e == 0 {
                return Err(Bad("zeros"));
            }
            b.code(0, u32::from(e & 31))?;
            zeros = usize::from(e >> 5);
        } else {
            zeros = have;
            let e = n * 32 + zeros * 2;
            b.code(u32::from(ZEROS[e]), u32::from(ZEROS[e + 1]))?;
        }
    }
    if n + zeros > len {
        return Err(Bad("zeros"));
    }
    let mut place = n + zeros - 1;
    for i in 0..n {
        block[place] = i16::try_from(level[i]).map_err(|_| Bad("level"))?;
        if i + 1 == n {
            break;
        }
        let mut run = 0usize;
        if zeros > 0 {
            let class = zeros.min(7);
            if B::READS {
                let w = b.peek16() >> 13;
                if class == 7 {
                    if w > 0 {
                        run = 7 - w as usize;
                        b.code(0, 3)?;
                    } else {
                        let z = b.peek16().leading_zeros() - 16;
                        if z > 10 {
                            return Err(Bad("run"));
                        }
                        run = z as usize + 4;
                        b.code(0, z + 1)?;
                    }
                } else {
                    let found = (0..=class).find(|&r| {
                        let e = class * 30 + r * 2;
                        let n = u32::from(RUN[e + 1]);
                        n > 0 && w >> (3 - n) == u32::from(RUN[e])
                    });
                    run = found.ok_or(Bad("run"))?;
                    b.code(0, u32::from(RUN[class * 30 + run * 2 + 1]))?;
                }
            } else {
                run = usize::from(at[i]) - usize::from(at[i + 1]) - 1;
                let e = class * 30 + run * 2;
                b.code(u32::from(RUN[e]), u32::from(RUN[e + 1]))?;
            }
            if run > zeros {
                return Err(Bad("run"));
            }
            zeros -= run;
        }
        place = place.checked_sub(run + 1).ok_or(Bad("run"))?;
    }
    Ok(n)
}

impl Reading<'_> {
    /// One macroblock after the skips before it.
    pub fn mb_cavlc<B: Bits>(
        &mut self,
        b: &mut B,
        codes: &Codes,
        mb: &mut Mb,
        now: &mut Seen,
        near: &Near,
        chroma: u32,
    ) -> Res<()> {
        let bs = self.slice.kind == Kind::B;
        let (was_t8, was_cbp) = (mb.t8, mb.cbp);
        let base = match self.slice.kind {
            Kind::I => 0,
            Kind::P => 5,
            Kind::B => 23,
        };
        let ty = b.ue(u32::from(mb.ty) + if mb.intra() { base } else { 0 })?;
        if ty >= base {
            if ty - base > 25 {
                return Err(Bad("macroblock type"));
            }
            mb.ty = (ty - base) as u8;
            intra_kind(mb);
        } else {
            mb.ty = ty as u8;
            mb.kind = match (bs, ty) {
                (true, 0) => DIRECT,
                (true, 22) | (false, 3) => EIGHT,
                (false, 4) => EIGHT,
                _ => INTER,
            };
        }
        if mb.kind == PCM {
            return Err(Bad("samples in a variable length slice"));
        }
        mb.t8 = false;
        if mb.intra() {
            if mb.kind == I4 && self.t8 && b.flag(was_t8)? {
                mb.t8 = true;
                mb.kind = I8;
            }
            let n = match mb.kind {
                I4 => 16,
                I8 => 4,
                _ => 0,
            };
            for m in &mut mb.mode[..n] {
                *m = if b.flag(*m == 8)? {
                    8
                } else {
                    b.u(3, u32::from(*m & 7))? as u8
                };
            }
            let m = b.ue(u32::from(mb.cmode))?;
            if m > 3 {
                return Err(Bad("chroma mode"));
            }
            mb.cmode = m as u8;
        } else {
            if mb.kind == EIGHT {
                for q in 0..4 {
                    let s = b.ue(u32::from(mb.sub[q]))?;
                    if s > if bs { 12 } else { 3 } {
                        return Err(Bad("quarter type"));
                    }
                    mb.sub[q] = s as u8;
                }
            }
            for l in 0..if bs { 2 } else { 1 } {
                let named = ref_places(mb, bs);
                for q in 0..4 {
                    let (lists, _) = quarter(mb, bs, q);
                    if named[q] && lists >> l & 1 == 1 && self.slice.refs[l] > 1 {
                        let v = u32::from(mb.refs[l][q]);
                        let v = if self.slice.refs[l] == 2 {
                            u32::from(!b.flag(v == 0)?)
                        } else {
                            b.ue(v)?
                        };
                        if v >= self.slice.refs[l] {
                            return Err(Bad("reference"));
                        }
                        mb.refs[l][q] = v as u8;
                    }
                }
                Self::spread_refs(mb, bs, l);
                for q in 0..4 {
                    now.far[l][q] = quarter(mb, bs, q).0 >> l & 1 == 1 && mb.refs[l][q] > 0;
                }
            }
            self.motion(mb, now, near, |_, _, _, v| b.se(v))?;
        }
        if mb.kind != I16 {
            let table = if mb.intra() { &CBP_INTRA } else { &CBP_INTER };
            let k = if B::READS {
                0
            } else {
                table.iter().position(|&c| c == was_cbp).unwrap_or(0) as u32
            };
            let k = b.ue(k)?;
            mb.cbp = *table.get(k as usize).ok_or(Bad("pattern"))?;
            if self.may_eight(mb) {
                mb.t8 = b.flag(was_t8)?;
            }
        }
        if mb.cbp == 0 && mb.kind != I16 {
            self.dqp = 0;
            return Ok(());
        }
        let v = b.se(i32::from(mb.dqp))?;
        self.next_qp(v)?;
        mb.dqp = v as i8;
        self.residual_cavlc(b, codes, mb, now, near, chroma)
    }

    fn residual_cavlc<B: Bits>(
        &self,
        b: &mut B,
        codes: &Codes,
        mb: &mut Mb,
        now: &mut Seen,
        near: &Near,
        chroma: u32,
    ) -> Res<()> {
        let mean = |l: Option<u8>, u: Option<u8>| match (l, u) {
            (Some(l), Some(u)) => usize::from((l + u + 1) >> 1),
            (Some(n), None) | (None, Some(n)) => usize::from(n),
            _ => 0,
        };
        let of = |s: &Seen, has: bool, at: usize| has.then(|| s.total[at]);
        let count = |now: &Seen, k: usize| {
            let (x, y) = (COL[k], ROW[k]);
            let at = y * 4 + x;
            let l = if x > 0 {
                Some(now.total[at - 1])
            } else {
                of(&near.left, near.has_left, at + 3)
            };
            let u = if y > 0 {
                Some(now.total[at - 4])
            } else {
                of(&near.up, near.has_up, at + 12)
            };
            mean(l, u)
        };
        if mb.kind == I16 {
            let nc = count(now, 0);
            if block_cavlc(b, codes, nc, &mut mb.dc)? > 0 {
                now.flags |= 1 << 16;
            }
        }
        for q in 0..4 {
            if mb.cbp >> q & 1 == 0 {
                continue;
            }
            for k in q * 4..q * 4 + 4 {
                let nc = count(now, k);
                let at = ROW[k] * 4 + COL[k];
                let n = if mb.t8 {
                    // Every fourth coefficient of the eight by eight block.
                    let mut part = [0i16; 16];
                    for (i, p) in part.iter_mut().enumerate() {
                        *p = mb.luma[q * 64 + 4 * i + (k & 3)];
                    }
                    let n = block_cavlc(b, codes, nc, &mut part)?;
                    for (i, p) in part.iter().enumerate() {
                        mb.luma[q * 64 + 4 * i + (k & 3)] = *p;
                    }
                    n
                } else {
                    let len = if mb.kind == I16 { 15 } else { 16 };
                    block_cavlc(b, codes, nc, &mut mb.luma[k * 16..k * 16 + len])?
                };
                now.total[at] = n as u8;
                now.flags |= u64::from(n > 0) << at;
            }
        }
        if mb.cbp >> 4 == 0 {
            return Ok(());
        }
        if chroma != 1 {
            return Err(Bad("4:2:2 in a variable length slice"));
        }
        for i in 0..2 {
            if block_cavlc(b, codes, 17, &mut mb.cdc[i][..4])? > 0 {
                now.flags |= 1 << (17 + i);
            }
        }
        if mb.cbp >> 4 == 2 {
            for i in 0..2 {
                let base = 16 + 8 * i;
                for k in 0..4 {
                    let l = if k & 1 == 1 {
                        Some(now.total[base + k - 1])
                    } else {
                        of(&near.left, near.has_left, base + k + 1)
                    };
                    let u = if k > 1 {
                        Some(now.total[base + k - 2])
                    } else {
                        of(&near.up, near.has_up, base + k + 2)
                    };
                    let n = block_cavlc(b, codes, mean(l, u), &mut mb.cac[i][k][..15])?;
                    now.total[base + k] = n as u8;
                    now.flags |= u64::from(n > 0) << (19 + 8 * i + k);
                }
            }
        }
        Ok(())
    }
}
