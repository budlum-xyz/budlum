//! H.265: the films and the photographs of today's telephones.
//!
//! One walk goes over a slice for everybody: who writes takes every decision
//! from the film and codes it by what stands around it; who reads takes it
//! from there and writes it as the film had it. What no walk follows to the
//! very end of its unit stays closed.

use crate::bits::{Bad, BitReader, Bits, CabacReader, CabacWriter, Res};
use crate::film::{
    cuts, escape, put_varint, stop, tail_of, take, take_varint, unescape, Behind, Tail,
};
use crate::mix::{spread, Coder, Curves, Reader, Set, Writer};
use std::ops::Range;

/// Contexts of the standard, by the element they belong to.
const SAO_MERGE: usize = 0;
const SAO_TYPE: usize = 1;
const SPLIT: usize = 2;
const LOSSLESS: usize = 5;
const SKIPPED: usize = 6;
const QP_DELTA: usize = 9;
const PRED_MODE: usize = 12;
const PART: usize = 13;
const LIKELY_MODE: usize = 17;
const CHROMA_MODE: usize = 18;
const MERGE: usize = 20;
const MERGE_INDEX: usize = 21;
const LISTS: usize = 22;
const REFERENCE: usize = 27;
const MOTION_0: usize = 31;
const MOTION_1: usize = 34;
const CANDIDATE: usize = 35;
const ROOT: usize = 36;
const SPLIT_TREE: usize = 37;
const CODED_LUMA: usize = 40;
const CODED_CHROMA: usize = 42;
const UNTRANSFORMED: usize = 47;
const LAST: [usize; 2] = [53, 71];
const GROUP: usize = 89;
const PLACE: usize = 93;
const ABOVE_1: usize = 137;
const ABOVE_2: usize = 161;
const CONTEXTS: usize = 167;

/// Where the contexts start, for I, P and B slices.
#[rustfmt::skip]
const FIRST: [[u8; CONTEXTS]; 3] = [
    [
        153, 200, 139, 141, 157, 154, 154, 154, 154, 154, 154, 154, 154, 184, 154, 154, 154, 184, 63,
        139, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 153,
        138, 138, 111, 141, 94, 138, 182, 154, 154, 139, 139, 139, 139, 139, 139, 110, 110, 124, 125,
        140, 153, 125, 127, 140, 109, 111, 143, 127, 111, 79, 108, 123, 63, 110, 110, 124, 125, 140,
        153, 125, 127, 140, 109, 111, 143, 127, 111, 79, 108, 123, 63, 91, 171, 134, 141, 111, 111, 125,
        110, 110, 94, 124, 108, 124, 107, 125, 141, 179, 153, 125, 107, 125, 141, 179, 153, 125, 107,
        125, 141, 179, 153, 125, 140, 139, 182, 182, 152, 136, 152, 136, 153, 136, 139, 111, 136, 139,
        111, 141, 111, 140, 92, 137, 138, 140, 152, 138, 139, 153, 74, 149, 92, 139, 107, 122, 152, 140,
        179, 166, 182, 140, 227, 122, 197, 138, 153, 136, 167, 152, 152,
    ],
    [
        153, 185, 107, 139, 126, 154, 197, 185, 201, 154, 154, 154, 149, 154, 139, 154, 154, 154, 152,
        139, 110, 122, 95, 79, 63, 31, 31, 153, 153, 153, 153, 140, 198, 140, 198, 168, 79, 124, 138,
        94, 153, 111, 149, 107, 167, 154, 154, 139, 139, 139, 139, 139, 139, 125, 110, 94, 110, 95, 79,
        125, 111, 110, 78, 110, 111, 111, 95, 94, 108, 123, 108, 125, 110, 94, 110, 95, 79, 125, 111,
        110, 78, 110, 111, 111, 95, 94, 108, 123, 108, 121, 140, 61, 154, 155, 154, 139, 153, 139, 123,
        123, 63, 153, 166, 183, 140, 136, 153, 154, 166, 183, 140, 136, 153, 154, 166, 183, 140, 136,
        153, 154, 170, 153, 123, 123, 107, 121, 107, 121, 167, 151, 183, 140, 151, 183, 140, 140, 140,
        154, 196, 196, 167, 154, 152, 167, 182, 182, 134, 149, 136, 153, 121, 136, 137, 169, 194, 166,
        167, 154, 167, 137, 182, 107, 167, 91, 122, 107, 167,
    ],
    [
        153, 160, 107, 139, 126, 154, 197, 185, 201, 154, 154, 154, 134, 154, 139, 154, 154, 183, 152,
        139, 154, 137, 95, 79, 63, 31, 31, 153, 153, 153, 153, 169, 198, 169, 198, 168, 79, 224, 167,
        122, 153, 111, 149, 92, 167, 154, 154, 139, 139, 139, 139, 139, 139, 125, 110, 124, 110, 95, 94,
        125, 111, 111, 79, 125, 126, 111, 111, 79, 108, 123, 93, 125, 110, 124, 110, 95, 94, 125, 111,
        111, 79, 125, 126, 111, 111, 79, 108, 123, 93, 121, 140, 61, 154, 170, 154, 139, 153, 139, 123,
        123, 63, 124, 166, 183, 140, 136, 153, 154, 166, 183, 140, 136, 153, 154, 166, 183, 140, 136,
        153, 154, 170, 153, 138, 138, 122, 121, 122, 121, 167, 151, 183, 140, 151, 183, 140, 140, 140,
        154, 196, 167, 167, 154, 152, 167, 182, 182, 134, 149, 136, 153, 121, 136, 122, 169, 208, 166,
        167, 154, 152, 167, 182, 107, 167, 91, 107, 107, 167,
    ],
];

/// The states at the start of a slice: the state doubled, plus the likely bit.
fn start_states(kind: usize, qp: i32) -> [u8; CONTEXTS] {
    FIRST[kind].map(|v| {
        let (slope, from) = (i32::from(v >> 4) * 5 - 45, (i32::from(v & 15) << 3) - 16);
        let pre = (((slope * qp.clamp(0, 51)) >> 4) + from).clamp(1, 126);
        if pre <= 63 {
            ((63 - pre) << 1) as u8
        } else {
            ((pre - 64) << 1 | 1) as u8
        }
    })
}

// --- parameter sets --------------------------------------------------------------

/// The pictures a picture may lean on: how far each lies in time, and whether
/// this one does.
#[derive(Clone, Default)]
struct Leans {
    before: Vec<(i64, bool)>,
    behind: Vec<(i64, bool)>,
}

impl Leans {
    fn used(&self) -> u32 {
        let used = |l: &[(i64, bool)]| l.iter().filter(|p| p.1).count() as u32;
        used(&self.before) + used(&self.behind)
    }

    /// Set `k` of `count`, told by itself or by one before it.
    fn read(r: &mut BitReader<'_>, all: &[Self], k: usize, count: usize) -> Res<Self> {
        if k > 0 && r.flag(false)? {
            let back = if k == count { r.ue(0)? as usize } else { 0 };
            let of = all
                .get(k.wrapping_sub(back + 1))
                .ok_or(Bad("reference set"))?;
            let sign = r.flag(false)?;
            let step = i64::from(r.ue(0)?) + 1;
            let step = if sign { -step } else { step };
            let (n, p) = (of.before.len(), of.behind.len());
            let mut told = Vec::new();
            for _ in 0..=n + p {
                let used = r.flag(false)?;
                told.push((used, used || r.flag(false)?));
            }
            let mut out = Self::default();
            let to = |d: i64, k: usize| told[k].1.then_some((d + step, told[k].0));
            let own = to(0, n + p);
            let before = (0..p).rev().map(|j| to(of.behind[j].0, n + j));
            let before = before
                .chain([own])
                .chain((0..n).map(|j| to(of.before[j].0, j)));
            out.before = before.flatten().filter(|d| d.0 < 0).collect();
            let behind = (0..n).rev().map(|j| to(of.before[j].0, j));
            let behind = behind
                .chain([own])
                .chain((0..p).map(|j| to(of.behind[j].0, n + j)));
            out.behind = behind.flatten().filter(|d| d.0 > 0).collect();
            if out.before.len() + out.behind.len() > 16 {
                return Err(Bad("reference set"));
            }
            return Ok(out);
        }
        let (n, p) = (r.ue(0)?, r.ue(0)?);
        if n > 16 || p > 16 {
            return Err(Bad("reference set"));
        }
        let mut list = |n: u32, sign: i64| -> Res<Vec<(i64, bool)>> {
            let mut at = 0;
            (0..n)
                .map(|_| {
                    at += sign * (i64::from(r.ue(0)?) + 1);
                    Ok((at, r.flag(false)?))
                })
                .collect()
        };
        Ok(Self {
            before: list(n, -1)?,
            behind: list(p, 1)?,
        })
    }
}

/// Samples that stand as they are: their bits, and the blocks that may.
#[derive(Clone, Copy)]
struct Plain {
    bits: [u32; 2],
    least: u32,
    most: u32,
}

#[derive(Clone)]
pub struct Sps {
    id: u32,
    chroma: bool,
    width: usize,
    height: usize,
    depth: [u32; 2],
    poc_bits: u32,
    /// Sizes as powers of two: the least coding block, the coding tree block,
    /// the least and the largest transform block.
    least: u32,
    tree: u32,
    least_tb: u32,
    most_tb: u32,
    /// How often a transform block may split: between pictures, within one.
    splits: [u32; 2],
    uneven: bool,
    offsets: bool,
    plain: Option<Plain>,
    leans: Vec<Leans>,
    /// Which long lasting pictures the set names are leaned on.
    long: Option<Vec<bool>>,
    past_motion: bool,
}

fn skip(r: &mut BitReader<'_>, mut n: u32) -> Res<()> {
    while n > 0 {
        r.u(n.min(32), 0)?;
        n -= n.min(32);
    }
    Ok(())
}

/// Lists of how coarse every frequency is: only their end matters here.
fn scales(r: &mut BitReader<'_>) -> Res<()> {
    for size in 0..4u32 {
        for _ in 0..if size == 3 { 2 } else { 6 } {
            if !r.flag(false)? {
                r.ue(0)?;
                continue;
            }
            if size > 1 {
                r.se(0)?;
            }
            for _ in 0..(1u32 << (4 + 2 * size)).min(64) {
                r.se(0)?;
            }
        }
    }
    Ok(())
}

fn sps(payload: &[u8]) -> Res<Sps> {
    let r = &mut BitReader::new(payload);
    r.u(4, 0)?;
    let layers = r.u(3, 0)?;
    r.u(3, 0)?;
    // Main, Main 10 and Main Still Picture; of the profile of extras what uses
    // none, which shows when a slice comes back.
    if !matches!(r.u(6, 0)? & 31, 1..=4) {
        return Err(Bad("profile"));
    }
    skip(r, 80 + 8)?;
    let mut there = Vec::new();
    for _ in 0..layers {
        there.push((r.flag(false)?, r.flag(false)?));
    }
    if layers > 0 {
        skip(r, 2 * (8 - layers))?;
    }
    for (profile, level) in there {
        skip(r, 88 * u32::from(profile) + 8 * u32::from(level))?;
    }
    let id = r.ue(0)?;
    let format = r.ue(0)?;
    if format > 1 {
        return Err(Bad("chroma format"));
    }
    let (width, height) = (r.ue(0)? as usize, r.ue(0)? as usize);
    if r.flag(false)? {
        for _ in 0..4 {
            r.ue(0)?;
        }
    }
    let depth = [r.ue(0)? + 8, r.ue(0)? + 8];
    let poc_bits = r.ue(0)? + 4;
    let from = if r.flag(false)? { 0 } else { layers };
    for _ in from..=layers {
        for _ in 0..3 {
            r.ue(0)?;
        }
    }
    let least = r.ue(0)?.min(9) + 3;
    let tree = least + r.ue(0)?.min(9);
    let least_tb = r.ue(0)?.min(9) + 2;
    let most_tb = least_tb + r.ue(0)?.min(9);
    let splits = [r.ue(0)?.min(9), r.ue(0)?.min(9)];
    if r.flag(false)? && r.flag(false)? {
        scales(r)?;
    }
    let (uneven, offsets) = (r.flag(false)?, r.flag(false)?);
    let plain = if r.flag(false)? {
        let bits = [r.u(4, 0)? + 1, r.u(4, 0)? + 1];
        let least = r.ue(0)?.min(9) + 3;
        let most = least + r.ue(0)?.min(9);
        r.flag(false)?;
        Some(Plain { bits, least, most })
    } else {
        None
    };
    let count = r.ue(0)? as usize;
    if count > 64 {
        return Err(Bad("reference sets"));
    }
    let mut leans: Vec<Leans> = Vec::new();
    for k in 0..count {
        let one = Leans::read(r, &leans, k, count)?;
        leans.push(one);
    }
    let long = if r.flag(false)? {
        let n = r.ue(0)?;
        if n > 32 {
            return Err(Bad("long lasting pictures"));
        }
        let mut used = Vec::new();
        for _ in 0..n {
            r.u(poc_bits.min(16), 0)?;
            used.push(r.flag(false)?);
        }
        Some(used)
    } else {
        None
    };
    let past_motion = r.flag(false)?;
    let cell = (1usize << least) - 1;
    let ok = (4..=6).contains(&tree)
        && least_tb < least
        && most_tb <= tree.min(5)
        && depth.iter().all(|d| *d <= 10)
        && poc_bits <= 16
        && (1..=8_192).contains(&width)
        && (1..=8_192).contains(&height)
        && width & cell == 0
        && height & cell == 0
        && plain.is_none_or(|p| p.most <= tree.min(5) && p.least >= least && p.most >= p.least)
        && plain.is_none_or(|p| p.bits[0] <= depth[0] && p.bits[1] <= depth[1]);
    if !ok {
        return Err(Bad("parameter set"));
    }
    Ok(Sps {
        id,
        chroma: format == 1,
        width,
        height,
        depth,
        poc_bits,
        least,
        tree,
        least_tb,
        most_tb,
        splits,
        uneven,
        offsets,
        plain,
        leans,
        long,
        past_motion,
    })
}

impl Sps {
    /// Coding tree blocks a row, and rows.
    const fn trees(&self) -> [usize; 2] {
        let one = 1usize << self.tree;
        [self.width.div_ceil(one), self.height.div_ceil(one)]
    }
}

/// How a picture is cut into tiles: columns and rows, and their sizes where
/// they are not even.
#[derive(Clone)]
struct Tiles {
    count: [usize; 2],
    sizes: Option<[Vec<usize>; 2]>,
}

impl Tiles {
    /// Where the tiles start along one side of `n` blocks, and its end.
    fn starts(&self, side: usize, n: usize) -> Option<Vec<usize>> {
        let count = self.count[side];
        let mut at = vec![0];
        for k in 1..count {
            at.push(match &self.sizes {
                Some(s) => at[k - 1] + s[side][k - 1],
                None => k * n / count,
            });
        }
        at.push(n);
        at.windows(2).all(|w| w[0] < w[1]).then_some(at)
    }
}

#[derive(Clone)]
pub struct Pps {
    id: u32,
    sps: u32,
    shown: bool,
    extra: u32,
    hides_signs: bool,
    starts_told: bool,
    refs: [u32; 2],
    qp: i32,
    untransformed: bool,
    /// How deep a block may still say how coarse it is.
    coarseness: Option<u32>,
    chroma_offsets: bool,
    weighted: [bool; 2],
    lossless: bool,
    tiles: Option<Tiles>,
    waves: bool,
    across: bool,
    edges: [bool; 2],
    lists: bool,
    more: bool,
    dependent: bool,
}

fn pps(payload: &[u8]) -> Res<Pps> {
    let r = &mut BitReader::new(payload);
    let (id, sps) = (r.ue(0)?, r.ue(0)?);
    let (dependent, shown) = (r.flag(false)?, r.flag(false)?);
    let extra = r.u(3, 0)?;
    let (hides_signs, starts_told) = (r.flag(false)?, r.flag(false)?);
    let refs = [r.ue(0)?.min(63) + 1, r.ue(0)?.min(63) + 1];
    let qp = 26 + r.se(0)?;
    r.flag(false)?;
    let untransformed = r.flag(false)?;
    let coarseness = if r.flag(false)? {
        Some(r.ue(0)?.min(9))
    } else {
        None
    };
    r.se(0)?;
    r.se(0)?;
    let chroma_offsets = r.flag(false)?;
    let weighted = [r.flag(false)?, r.flag(false)?];
    let lossless = r.flag(false)?;
    let (tiled, waves) = (r.flag(false)?, r.flag(false)?);
    let tiles = if tiled {
        let count = [r.ue(0)?.min(63) as usize + 1, r.ue(0)?.min(63) as usize + 1];
        let sizes = if r.flag(false)? {
            None
        } else {
            let mut side = |n: usize| -> Res<Vec<usize>> {
                (1..n)
                    .map(|_| Ok(r.ue(0)?.min(1 << 14) as usize + 1))
                    .collect()
            };
            Some([side(count[0])?, side(count[1])?])
        };
        r.flag(false)?;
        Some(Tiles { count, sizes })
    } else {
        None
    };
    let across = r.flag(false)?;
    // Whether a slice may say otherwise, and whether edges stay as they are.
    let mut edges = [false; 2];
    if r.flag(false)? {
        edges = [r.flag(false)?, r.flag(false)?];
        if !edges[1] {
            r.se(0)?;
            r.se(0)?;
        }
    }
    if r.flag(false)? {
        scales(r)?;
    }
    let lists = r.flag(false)?;
    r.ue(0)?;
    let more = r.flag(false)?;
    if tiled && waves {
        return Err(Bad("tiles in waves"));
    }
    Ok(Pps {
        id,
        sps,
        shown,
        extra,
        hides_signs,
        starts_told,
        refs,
        qp,
        untransformed,
        coarseness,
        chroma_offsets,
        weighted,
        lossless,
        tiles,
        waves,
        across,
        edges,
        lists,
        more,
        dependent,
    })
}

// --- slices ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    I,
    P,
    B,
}

#[derive(Debug, Clone)]
pub struct Head {
    pub first: bool,
    /// Its first coding tree block, by rows.
    address: usize,
    kind: Kind,
    refs: [u32; 2],
    qp: i32,
    /// Which starting states.
    start: usize,
    offsets: [bool; 2],
    merges: u32,
    /// The second motion of two is told by the first alone.
    one_motion: bool,
    /// Bytes the head takes, without the two of the unit.
    pub bytes: usize,
    poc: u32,
    /// Counting starts anew.
    anew: bool,
    /// Others count from this one.
    counts: bool,
}

/// Whether a unit's first two bytes are those of a slice of the first layer.
fn is_slice(head: [u8; 2]) -> bool {
    head[0] & 0x81 == 0 && matches!(head[0] >> 1, 0..=9 | 16..=21) && matches!(head[1], 1..=7)
}

const fn bits_for(n: usize) -> u32 {
    usize::BITS - n.saturating_sub(1).leading_zeros()
}

pub fn head(payload: &[u8], unit: [u8; 2], sets: &Sets) -> Res<(Head, usize, usize)> {
    let r = &mut BitReader::new(payload);
    let ty = unit[0] >> 1;
    let first = r.flag(false)?;
    if ty >= 16 {
        r.flag(false)?;
    }
    let id = r.ue(0)?;
    let find = |all: &[Pps]| all.iter().position(|p| p.id == id);
    let p = find(&sets.pps).ok_or(Bad("no picture parameters"))?;
    let pps = &sets.pps[p];
    let s = sets
        .sps
        .iter()
        .position(|s| s.id == pps.sps)
        .ok_or(Bad("no sequence parameters"))?;
    let sps = &sets.sps[s];
    let [w, h] = sps.trees();
    let mut address = 0;
    if !first {
        if pps.dependent && r.flag(false)? {
            return Err(Bad("a slice that goes on"));
        }
        address = r.u(bits_for(w * h), 0)? as usize;
        if address >= w * h {
            return Err(Bad("slice address"));
        }
    }
    r.u(pps.extra, 0)?;
    let kind = match r.ue(0)? {
        0 => Kind::B,
        1 => Kind::P,
        2 => Kind::I,
        _ => return Err(Bad("slice type")),
    };
    if pps.shown {
        r.flag(false)?;
    }
    let anew = matches!(ty, 19 | 20);
    let (mut poc, mut used, mut past_motion) = (0, 0, false);
    if !anew {
        poc = r.u(sps.poc_bits, 0)?;
        used += if r.flag(false)? {
            let k = r.u(bits_for(sps.leans.len()), 0)? as usize;
            sps.leans.get(k).ok_or(Bad("reference set"))?.used()
        } else {
            let n = sps.leans.len();
            Leans::read(r, &sps.leans, n, n)?.used()
        };
        if let Some(long) = &sps.long {
            let named = if long.is_empty() { 0 } else { r.ue(0)? };
            let all = named.saturating_add(r.ue(0)?);
            if all > 32 {
                return Err(Bad("long lasting pictures"));
            }
            for i in 0..all {
                used += u32::from(if i < named {
                    let k = r.u(bits_for(long.len()), 0)? as usize;
                    *long.get(k).ok_or(Bad("long lasting picture"))?
                } else {
                    r.u(sps.poc_bits, 0)?;
                    r.flag(false)?
                });
                if r.flag(false)? {
                    r.ue(0)?;
                }
            }
        }
        past_motion = sps.past_motion && r.flag(false)?;
    }
    let mut offsets = [false; 2];
    if sps.offsets {
        offsets[0] = r.flag(false)?;
        offsets[1] = sps.chroma && r.flag(false)?;
    }
    let (mut refs, mut one_motion, mut turned, mut merges) = ([0; 2], false, false, 1);
    if kind != Kind::I {
        let two = kind == Kind::B;
        refs = pps.refs;
        if r.flag(false)? {
            refs[0] = r.ue(0)?.min(63) + 1;
            if two {
                refs[1] = r.ue(0)?.min(63) + 1;
            }
        }
        if refs[0] > 16 || refs[1] > 16 {
            return Err(Bad("reference count"));
        }
        if pps.lists && used > 1 {
            for &n in &refs[..1 + usize::from(two)] {
                if r.flag(false)? {
                    for _ in 0..n {
                        r.u(bits_for(used as usize), 0)?;
                    }
                }
            }
        }
        one_motion = two && r.flag(false)?;
        turned = pps.starts_told && r.flag(false)?;
        if past_motion {
            let from = usize::from(two && !r.flag(false)?);
            if refs[from] > 1 {
                r.ue(0)?;
            }
        }
        if pps.weighted[usize::from(two)] {
            weights(r, &refs[..1 + usize::from(two)], sps.chroma)?;
        }
        merges = 5u32.checked_sub(r.ue(0)?).ok_or(Bad("merges"))?;
        if merges == 0 {
            return Err(Bad("merges"));
        }
    }
    let qp = pps.qp + r.se(0)?;
    if pps.chroma_offsets {
        r.se(0)?;
        r.se(0)?;
    }
    let mut edges = pps.edges[1];
    if pps.edges[0] && r.flag(false)? {
        edges = r.flag(false)?;
        if !edges {
            r.se(0)?;
            r.se(0)?;
        }
    }
    if pps.across && (offsets[0] || offsets[1] || !edges) {
        r.flag(false)?;
    }
    if pps.tiles.is_some() || pps.waves {
        let n = r.ue(0)?;
        if n as usize > w * h {
            return Err(Bad("entry points"));
        }
        if n > 0 {
            let bits = r.ue(0)?.min(32) + 1;
            for _ in 0..n {
                r.u(bits.min(32), 0)?;
            }
        }
    }
    if pps.more {
        let n = r.ue(0)?;
        skip(r, n.min(256) * 8)?;
    }
    if !r.flag(false)? || !(-12..=51).contains(&qp) {
        return Err(Bad("slice header"));
    }
    while r.at & 7 != 0 {
        if r.flag(false)? {
            return Err(Bad("alignment"));
        }
    }
    let start = match (kind, turned) {
        (Kind::I, _) => 0,
        (Kind::P, false) | (Kind::B, true) => 1,
        _ => 2,
    };
    Ok((
        Head {
            first,
            address,
            kind,
            refs,
            qp,
            start,
            offsets,
            merges,
            one_motion,
            bytes: r.at / 8,
            poc,
            anew,
            counts: unit[1] == 1 && !matches!(ty, 6..=9) && (ty >= 16 || ty & 1 == 1),
        },
        s,
        p,
    ))
}

/// How every reference is weighed: only the end matters here.
fn weights(r: &mut BitReader<'_>, refs: &[u32], chroma: bool) -> Res<()> {
    r.ue(0)?;
    if chroma {
        r.se(0)?;
    }
    for &n in refs {
        let mut told = Vec::new();
        for _ in 0..n {
            told.push([r.flag(false)?, false]);
        }
        if chroma {
            for t in &mut told {
                t[1] = r.flag(false)?;
            }
        }
        for t in told {
            for _ in 0..2 * u32::from(t[0]) + 4 * u32::from(t[1]) {
                r.se(0)?;
            }
        }
    }
    Ok(())
}

/// The parameter sets of one film, and the record they came in.
///
/// Convenience: the parameter sets of a HEVC film, inside the crate.
#[derive(Clone, Default)]
pub struct Sets {
    pub sps: Vec<Sps>,
    pub pps: Vec<Pps>,
    pub record: Vec<u8>,
}

impl Sets {
    pub fn take(&mut self, nal: &[u8]) {
        if nal.len() < 4 {
            return;
        }
        let payload = unescape(&nal[2..]);
        match nal[0] >> 1 {
            33 => {
                if let Ok(s) = sps(&payload) {
                    self.sps.retain(|o| o.id != s.id);
                    self.sps.push(s);
                }
            }
            34 => {
                if let Ok(p) = pps(&payload) {
                    self.pps.retain(|o| o.id != p.id);
                    self.pps.push(p);
                }
            }
            _ => {}
        }
    }

    /// The sets of a decoder's record; `None` where it holds none.
    pub fn of(record: &[u8]) -> Option<Self> {
        let mut sets = Self::default();
        if *record.first()? != 1 || record.get(21)? & 3 != 3 {
            return None;
        }
        let mut at = 23;
        for _ in 0..*record.get(22)? {
            let n = usize::from(*record.get(at + 1)?) << 8 | usize::from(*record.get(at + 2)?);
            at += 3;
            for _ in 0..n {
                let len = usize::from(*record.get(at)?) << 8 | usize::from(*record.get(at + 1)?);
                sets.take(record.get(at + 2..at + 2 + len)?);
                at += 2 + len;
            }
        }
        sets.record = record[..at].to_vec();
        (!sets.sps.is_empty() && !sets.pps.is_empty()).then_some(sets)
    }
}

// --- decisions ----------------------------------------------------------------------

/// How the film codes a decision.
///
/// Convenience: the bound of a slice walker, inside the crate.
#[derive(Clone, Copy)]
pub enum How {
    /// By one of its contexts.
    By(usize),
    /// Even odds.
    Even,
}

/// Where decisions come from, and where they go.
///
/// Convenience: the bound of a slice walker, inside the crate.
pub trait Flow {
    /// Whether what stands around matters.
    const LEARNS: bool;
    fn shape(&mut self, how: How, at: &[u32; 7], id: usize, set: usize) -> bool;
    fn level(&mut self, how: How, at: &[u32; LEVEL], node: usize, sets: [usize; 3]) -> bool;
    /// Nothing says anything of it.
    fn even(&mut self) -> bool;
    /// Whether something ends here.
    fn end(&mut self) -> bool;
    /// Bytes that stand as they are; none where only the coder starts anew.
    fn plain(&mut self, bytes: &mut [u8]) -> Res<()>;
    /// The states of the film's contexts now, and others in their place.
    fn states(&self) -> [u8; CONTEXTS];
    fn start(&mut self, states: [u8; CONTEXTS]);
    fn dry(&self) -> bool;
}

/// So many things a level is asked by.
const LEVEL: usize = 15;

/// What was learned of decisions so far.
pub struct Learned {
    t: Curves,
    /// The log-odds of a one in every state of the film's contexts.
    odds: [i16; 128],
    shape: Set<7, 16, { 1 << 14 }>,
    level: Set<LEVEL, 32, { 1 << 16 }>,
}

impl Learned {
    fn new() -> Self {
        let t = Curves::new();
        let odds = std::array::from_fn(|s| {
            // The less likely one in 1/65536: a half, less by 0,949 a state.
            let less = (0..s >> 1).fold(32_768u64, |p, _| (p * 62_208) >> 16);
            let one = if s & 1 == 1 { 65_535 - less } else { less };
            t.odds(one as u16)
        });
        Self {
            t,
            odds,
            shape: Set::new([256, 1024, 1], 1024, 255, 192),
            level: Set::new([256, 2048, 1024], 2048, 400, 96),
        }
    }

    /// What the film itself expects, by the state of its context, and that
    /// something is always said.
    #[inline(always)]
    fn film(&self, how: How, states: &[u8; CONTEXTS]) -> [i16; 2] {
        match how {
            How::By(ctx) => [self.odds[usize::from(states[ctx] & 127)], 256],
            How::Even => [0, 256],
        }
    }

    #[inline(always)]
    fn shape<C: Coder>(
        &mut self,
        c: &mut C,
        at: &[u32; 7],
        id: usize,
        set: usize,
        film: [i16; 2],
        v: bool,
    ) -> bool {
        let sets = [id, id << 3 ^ set, 0];
        self.shape
            .told(&self.t, c, at, 1, sets, id << 2 | set & 3, film, v)
    }

    #[inline(always)]
    fn level<C: Coder>(
        &mut self,
        c: &mut C,
        at: &[u32; LEVEL],
        node: usize,
        sets: [usize; 3],
        film: [i16; 2],
        v: bool,
    ) -> bool {
        self.level
            .told(&self.t, c, at, node, sets, sets[1], film, v)
    }
}

/// Reads a film and writes it again: what is the same can be opened.
struct Echo<'a> {
    pub from: CabacReader<'a, CONTEXTS>,
    pub to: CabacWriter<CONTEXTS>,
}

/// Reads a film and codes it by what was learned.
pub struct Take<'a, 'b, C> {
    pub from: CabacReader<'a, CONTEXTS>,
    pub to: &'b mut C,
    pub learned: &'b mut Learned,
}

/// Reads what was coded so, and writes the film.
pub struct Give<'b, C> {
    pub from: &'b mut C,
    pub to: CabacWriter<CONTEXTS>,
    pub learned: &'b mut Learned,
}

use crate::bits::Bins;

macro_rules! film {
    ($film:expr, $how:expr, $v:expr) => {
        match $how {
            How::By(ctx) => $film.bin(ctx, $v),
            How::Even => $film.bypass($v),
        }
    };
}

impl Flow for Echo<'_> {
    const LEARNS: bool = false;
    fn shape(&mut self, how: How, _: &[u32; 7], _: usize, _: usize) -> bool {
        let v = film!(self.from, how, false);
        film!(self.to, how, v)
    }
    fn level(&mut self, how: How, _: &[u32; LEVEL], _: usize, _: [usize; 3]) -> bool {
        let v = film!(self.from, how, false);
        film!(self.to, how, v)
    }
    fn even(&mut self) -> bool {
        let v = self.from.bypass(false);
        self.to.bypass(v)
    }
    fn end(&mut self) -> bool {
        let v = self.from.end(false);
        self.to.end(v)
    }
    fn plain(&mut self, bytes: &mut [u8]) -> Res<()> {
        self.from.plain(bytes)?;
        self.to.plain(bytes)
    }
    fn states(&self) -> [u8; CONTEXTS] {
        self.from.states
    }
    fn start(&mut self, states: [u8; CONTEXTS]) {
        (self.from.states, self.to.states) = (states, states);
    }
    fn dry(&self) -> bool {
        self.from.dry()
    }
}

/// Bytes as they are, eight even decisions each.
fn bytes<C: Coder>(c: &mut C, bytes: &mut [u8]) {
    for b in bytes {
        *b = (0..8).rev().fold(0, |a, i| {
            a << 1 | u8::from(c.code(32_768, *b >> i & 1 == 1))
        });
    }
}

impl<C: Coder> Flow for Take<'_, '_, C> {
    const LEARNS: bool = true;
    #[inline(always)]
    fn shape(&mut self, how: How, at: &[u32; 7], id: usize, set: usize) -> bool {
        let film = self.learned.film(how, &self.from.states);
        let v = film!(self.from, how, false);
        self.learned.shape(self.to, at, id, set, film, v)
    }
    #[inline(always)]
    fn level(&mut self, how: How, at: &[u32; LEVEL], node: usize, sets: [usize; 3]) -> bool {
        let film = self.learned.film(how, &self.from.states);
        let v = film!(self.from, how, false);
        self.learned.level(self.to, at, node, sets, film, v)
    }
    #[inline(always)]
    fn even(&mut self) -> bool {
        let v = self.from.bypass(false);
        self.to.code(32_768, v)
    }
    fn end(&mut self) -> bool {
        let v = self.from.end(false);
        let id = 255;
        self.learned
            .shape(self.to, &[id; 7], id as usize, 0, [0; 2], v)
    }
    fn plain(&mut self, held: &mut [u8]) -> Res<()> {
        self.from.plain(held)?;
        bytes(self.to, held);
        Ok(())
    }
    fn states(&self) -> [u8; CONTEXTS] {
        self.from.states
    }
    fn start(&mut self, states: [u8; CONTEXTS]) {
        self.from.states = states;
    }
    fn dry(&self) -> bool {
        self.from.dry()
    }
}

impl<C: Coder> Flow for Give<'_, C> {
    const LEARNS: bool = true;
    #[inline(always)]
    fn shape(&mut self, how: How, at: &[u32; 7], id: usize, set: usize) -> bool {
        let film = self.learned.film(how, &self.to.states);
        let v = self.learned.shape(self.from, at, id, set, film, false);
        film!(self.to, how, v)
    }
    #[inline(always)]
    fn level(&mut self, how: How, at: &[u32; LEVEL], node: usize, sets: [usize; 3]) -> bool {
        let film = self.learned.film(how, &self.to.states);
        let v = self.learned.level(self.from, at, node, sets, film, false);
        film!(self.to, how, v)
    }
    #[inline(always)]
    fn even(&mut self) -> bool {
        let v = self.from.code(32_768, false);
        self.to.bypass(v)
    }
    fn end(&mut self) -> bool {
        let id = 255;
        let v = self
            .learned
            .shape(self.from, &[id; 7], id as usize, 0, [0; 2], false);
        self.to.end(v)
    }
    fn plain(&mut self, held: &mut [u8]) -> Res<()> {
        bytes(self.from, held);
        self.to.plain(held)
    }
    fn states(&self) -> [u8; CONTEXTS] {
        self.to.states
    }
    fn start(&mut self, states: [u8; CONTEXTS]) {
        self.to.states = states;
    }
    fn dry(&self) -> bool {
        self.from.dry()
    }
}

// --- the walk -------------------------------------------------------------------------

/// How a block came about.
const PASSED: u8 = 0;
const MERGED: u8 = 1;
const MOVED: u8 = 2;
const WITHIN: u8 = 3;
const SAMPLES: u8 = 4;
const NOWHERE: u8 = 7;

/// What is kept of four by four samples.
#[derive(Clone, Copy)]
pub struct Cell {
    kind: u8,
    depth: u8,
    /// The direction the luma was foretold from; 1 where there is none.
    mode: u8,
    /// The transform block's size as a power of two.
    tb: u8,
    /// How much was left to say of every component, in steps.
    energy: [u8; 3],
    /// How far the motion went off, in steps.
    far: u8,
    merge: u8,
    part: u8,
}

impl Cell {
    const NONE: Self = Self {
        kind: NOWHERE,
        depth: 0,
        mode: 1,
        tb: 0,
        energy: [0; 3],
        far: 0,
        merge: 0,
        part: 0,
    };
}

/// What is kept of a picture.
#[derive(Clone)]
pub struct Picture {
    cells: Vec<Cell>,
    /// The slice every coding tree block is of, and its kinds of offsets.
    trees: Vec<(u32, [u8; 2])>,
}

impl Picture {
    pub fn new(s: &Sps) -> Self {
        let [w, h] = s.trees();
        Self {
            cells: vec![Cell::NONE; (s.width / 4) * (s.height / 4)],
            trees: vec![(0, [0; 2]); w * h],
        }
    }
}

/// The order of the coding tree blocks, and the tile of each by rows.
pub struct Order {
    by_row: Vec<u32>,
    place: Vec<u32>,
    tile: Vec<u16>,
}

impl Order {
    pub fn new(s: &Sps, p: &Pps) -> Option<Self> {
        let [w, h] = s.trees();
        let Some(tiles) = &p.tiles else {
            let all: Vec<u32> = (0..(w * h) as u32).collect();
            return Some(Self {
                by_row: all.clone(),
                place: all,
                tile: vec![0; w * h],
            });
        };
        let (columns, rows) = (tiles.starts(0, w)?, tiles.starts(1, h)?);
        let mut by_row = Vec::with_capacity(w * h);
        let (mut place, mut tile) = (vec![0; w * h], vec![0; w * h]);
        let mut number = 0;
        for r in rows.windows(2) {
            for c in columns.windows(2) {
                for y in r[0]..r[1] {
                    for x in c[0]..c[1] {
                        place[y * w + x] = by_row.len() as u32;
                        tile[y * w + x] = number;
                        by_row.push((y * w + x) as u32);
                    }
                }
                number += 1;
            }
        }
        Some(Self {
            by_row,
            place,
            tile,
        })
    }
}

/// Sixteen steps of a size.
#[inline(always)]
fn step(v: u32) -> u32 {
    match v {
        0..=4 => v,
        5..=6 => 5,
        7..=9 => 6,
        10..=13 => 7,
        14..=19 => 8,
        20..=28 => 9,
        29..=42 => 10,
        43..=64 => 11,
        65..=100 => 12,
        101..=160 => 13,
        161..=300 => 14,
        _ => 15,
    }
}

/// Places of a square of `N` by `N` in one of three orders: along the slants,
/// by rows, by columns; `y << 4 | x`.
const fn scan<const N: usize, const A: usize>(way: usize) -> [u8; A] {
    let mut out = [0u8; A];
    let (mut i, mut x, mut y) = (0, 0isize, 0isize);
    if way > 0 {
        while i < A {
            let (a, b) = (i / N, i % N);
            out[i] = if way == 1 { a << 4 | b } else { b << 4 | a } as u8;
            i += 1;
        }
        return out;
    }
    while i < A {
        while y >= 0 {
            if (x as usize) < N && (y as usize) < N {
                out[i] = ((y as usize) << 4 | x as usize) as u8;
                i += 1;
            }
            y -= 1;
            x += 1;
        }
        y = x;
        x = 0;
    }
    out
}

const FOUR: [[u8; 16]; 3] = [scan::<4, 16>(0), scan::<4, 16>(1), scan::<4, 16>(2)];
const ONE: [u8; 1] = [0];
const TWO: [[u8; 4]; 3] = [scan::<2, 4>(0), scan::<2, 4>(1), scan::<2, 4>(2)];
const EIGHT: [u8; 64] = scan::<8, 64>(0);

/// Which context asks for a place in a block of four by four.
const PLACES_4: [u8; 16] = [0, 1, 4, 5, 2, 3, 4, 5, 6, 6, 8, 8, 7, 7, 8, 8];

/// A walk over one slice.
struct Walk<'a, F> {
    f: F,
    s: &'a Sps,
    p: &'a Pps,
    h: &'a Head,
    now: &'a mut Picture,
    past: &'a Picture,
    width: usize,
    /// Whether the coding tree blocks to the left and above may be asked.
    reach: [bool; 2],
    /// Whether this group of blocks said how coarse it is, and what the last
    /// one said.
    told: bool,
    delta: u32,
}

/// What a coding block says to its transform blocks.
#[derive(Clone, Copy)]
struct Block {
    x: usize,
    y: usize,
    within: bool,
    /// Foretold in four parts.
    four: bool,
    /// Split though nothing says so.
    split: bool,
    deepest: u32,
    lossless: bool,
    modes: [u8; 4],
    chroma: u8,
    size: u32,
}

/// Follow a slice from its first decision to its last.
pub fn follow<F: Flow>(
    f: F,
    (s, p, h): (&Sps, &Pps, &Head),
    order: &Order,
    (now, past): (&mut Picture, &Picture),
    number: u32,
) -> Res<F> {
    let first = start_states(h.start, h.qp);
    let [w, all] = [s.trees()[0], order.by_row.len()];
    let mut at = order.place[h.address] as usize;
    let mut walk = Walk {
        f,
        s,
        p,
        h,
        now,
        past,
        width: s.width / 4,
        reach: [false; 2],
        told: false,
        delta: 0,
    };
    let mut wave: Option<(usize, [u8; CONTEXTS])> = None;
    loop {
        let here = order.by_row[at] as usize;
        let (x, y) = (here % w, here / w);
        let mine = |t: usize| walk.now.trees[t].0 == number && order.tile[t] == order.tile[here];
        walk.reach = [x > 0 && mine(here - 1), y > 0 && mine(here - w)];
        walk.now.trees[here] = (number, [0; 2]);
        if h.offsets != [false; 2] {
            walk.offsets(here, w)?;
        }
        walk.tree(x << s.tree, y << s.tree, s.tree, 0)?;
        if p.waves && x == 1 {
            wave = Some((y, walk.f.states()));
        }
        at += 1;
        if walk.f.end() {
            return Ok(walk.f);
        }
        if at >= all || walk.f.dry() {
            return Err(Bad("too many blocks"));
        }
        let next = order.by_row[at] as usize;
        let turn = order.tile[next] != order.tile[here];
        if turn || (p.waves && next.is_multiple_of(w)) {
            if !walk.f.end() {
                return Err(Bad("a part that goes on"));
            }
            walk.f.plain(&mut [])?;
            walk.f.start(match wave {
                Some((row, states)) if p.waves && row == y => states,
                _ => first,
            });
        }
    }
}

impl<F: Flow> Walk<'_, F> {
    #[inline(always)]
    fn ask(&mut self, how: How, id: usize, q: [u32; 6]) -> bool {
        let mut at = [0u32; 7];
        if F::LEARNS {
            at[0] = spread(0, id as u32);
            for i in 0..6 {
                at[i + 1] = spread(i as u32 + 1, (id as u32) << 24 ^ q[i]);
            }
        }
        self.f
            .shape(how, &at, id, (q[0] ^ q[0] >> 7) as usize & 127)
    }

    /// The cell to the left, the one above and the one of the picture before.
    #[inline(always)]
    fn near(&self, x: usize, y: usize) -> [Cell; 3] {
        let at = (y >> 2) * self.width + (x >> 2);
        let edge = (1usize << self.s.tree) - 1;
        let left = x & edge != 0 || self.reach[0];
        let up = y & edge != 0 || self.reach[1];
        [
            if left {
                self.now.cells[at - 1]
            } else {
                Cell::NONE
            },
            if up {
                self.now.cells[at - self.width]
            } else {
                Cell::NONE
            },
            self.past.cells[at],
        ]
    }

    #[inline(always)]
    fn paint(&mut self, x: usize, y: usize, w: usize, h: usize, one: impl Fn(&mut Cell)) {
        for row in y >> 2..(y + h) >> 2 {
            let at = row * self.width;
            self.now.cells[at + (x >> 2)..at + ((x + w) >> 2)]
                .iter_mut()
                .for_each(&one);
        }
    }

    /// The offsets the samples of a coding tree block get.
    fn offsets(&mut self, here: usize, w: usize) -> Res<()> {
        let old = self.past.trees[here].1;
        let known = |t: [u8; 2]| u32::from(t[0]) | u32::from(t[1]) << 2;
        let mut around = [15u32; 2];
        for (side, back) in [1, w].into_iter().enumerate() {
            if !self.reach[side] {
                continue;
            }
            let there = self.now.trees[here - back].1;
            around[side] = known(there);
            let q = around[0] | around[1] << 4 | known(old) << 8;
            let same = self.ask(
                How::By(SAO_MERGE),
                1 + side,
                [q, around[side], known(old), 0, 0, 0],
            );
            if same {
                self.now.trees[here].1 = there;
                return Ok(());
            }
        }
        let around = around[0] | around[1] << 4 | known(old) << 8;
        let mut kinds = [0u8; 2];
        for c in 0..if self.s.chroma { 3 } else { 1 } {
            if !self.h.offsets[c.min(1)] {
                continue;
            }
            if c < 2 {
                let q = [around, u32::from(kinds[0]), known(old), around & 15, 0, 0];
                kinds[c] = if !self.ask(How::By(SAO_TYPE), 3 + c, q) {
                    0
                } else {
                    1 + u8::from(self.ask(How::Even, 5 + c, q))
                };
            }
            let kind = u32::from(kinds[c.min(1)]);
            if kind == 0 {
                continue;
            }
            let most = (1u32 << (self.s.depth[c.min(1)] - 5)) - 1;
            let base = c as u32 | kind << 2;
            let mut sizes = [0u32; 4];
            let mut before = 0;
            for i in 0..4 {
                let mut n = 0;
                let slot = base | (i as u32) << 4 | before << 8;
                while n < most
                    && self.ask(
                        How::Even,
                        7,
                        [
                            slot | n << 12,
                            base | n << 4,
                            n,
                            slot | n << 12 | around << 16,
                            0,
                            0,
                        ],
                    )
                {
                    n += 1;
                }
                (sizes[i], before) = (n, n.min(7));
            }
            if kind == 1 {
                for n in sizes {
                    if n > 0 {
                        self.f.even();
                    }
                }
                self.number(5, 8, base);
            } else if c < 2 {
                self.number(2, 9, base);
            }
        }
        self.now.trees[here].1 = kinds;
        Ok(())
    }

    /// `bits` even decisions of the film, the highest first.
    fn number(&mut self, bits: u32, id: usize, q: u32) -> u32 {
        let mut v = 1;
        for _ in 0..bits {
            v = v << 1 | u32::from(self.ask(How::Even, id, [v | q << 8, v, 0, 0, 0, 0]));
        }
        v - (1 << bits)
    }

    fn tree(&mut self, x: usize, y: usize, log: u32, depth: u32) -> Res<()> {
        let size = 1usize << log;
        let whole = x + size <= self.s.width && y + size <= self.s.height;
        let split = if whole && log > self.s.least {
            let [left, up, past] = self.near(x, y);
            let deep = |c: Cell| {
                if c.kind == NOWHERE {
                    7
                } else {
                    u32::from(c.depth)
                }
            };
            let deeper = |c: Cell| u32::from(c.kind != NOWHERE && u32::from(c.depth) > depth);
            let c = deeper(left) + deeper(up);
            let half = size >> 1;
            let [_, _, middle] = self.near_past(x + half, y + half);
            let (l, u, p, m) = (deep(left), deep(up), deep(past), deep(middle));
            let kinds = u32::from(left.kind) | u32::from(up.kind) << 3 | u32::from(past.kind) << 6;
            let coarse = depth | c << 2;
            let rest = step(u32::from(past.energy[0]) + u32::from(middle.energy[0]));
            self.ask(
                How::By(SPLIT + c as usize),
                10,
                [
                    coarse,
                    depth | l << 2 | u << 5,
                    depth | p << 2 | m << 5 | c << 8,
                    depth | kinds << 2,
                    depth | l << 2 | u << 5 | p << 8 | m << 11,
                    coarse | rest << 4 | u32::from(past.kind) << 8,
                ],
            )
        } else {
            log > self.s.least
        };
        if self.p.coarseness.is_some_and(|d| log + d >= self.s.tree) {
            self.told = false;
        }
        if !split {
            return self.block(x, y, log, depth);
        }
        let half = size >> 1;
        for (x, y) in [(x, y), (x + half, y), (x, y + half), (x + half, y + half)] {
            if x < self.s.width && y < self.s.height {
                self.tree(x, y, log - 1, depth + 1)?;
            }
        }
        Ok(())
    }

    /// The cell at a place of the picture before, or none outside of it.
    fn near_past(&self, x: usize, y: usize) -> [Cell; 3] {
        let there = x < self.s.width && y < self.s.height;
        let cell = |k: usize| self.past.cells[(y >> 2) * self.width + (x >> 2) + k];
        [
            Cell::NONE,
            Cell::NONE,
            if there { cell(0) } else { Cell::NONE },
        ]
    }

    /// A coding block.
    fn block(&mut self, x: usize, y: usize, log: u32, depth: u32) -> Res<()> {
        let size = 1usize << log;
        let [left, up, past] = self.near(x, y);
        let kinds = u32::from(left.kind) | u32::from(up.kind) << 3 | u32::from(past.kind) << 6;
        let base = depth | log << 2;
        let q = |v: u32| {
            [
                v | base << 4,
                v | kinds << 4 | base << 16,
                v | (u32::from(left.kind) | u32::from(up.kind) << 3) << 4,
                v | u32::from(past.kind) << 4 | u32::from(past.depth) << 8 | base << 16,
                v | u32::from(left.depth) << 4
                    | u32::from(up.depth) << 7
                    | u32::from(past.depth) << 10
                    | base << 16,
                v | u32::from(past.energy[0]) << 4
                    | u32::from(left.energy[0]) << 8
                    | u32::from(up.energy[0]) << 12,
            ]
        };
        let lossless = self.p.lossless && self.ask(How::By(LOSSLESS), 11, q(0));
        let mut cell = Cell {
            kind: WITHIN,
            depth: depth as u8,
            ..Cell::NONE
        };
        let mut within = true;
        if self.h.kind != Kind::I {
            let passed = |c: Cell| usize::from(c.kind == PASSED);
            let c = passed(left) + passed(up);
            if self.ask(How::By(SKIPPED + c), 12, q(c as u32)) {
                cell.kind = PASSED;
                cell.merge = self.merge(left, up, base) as u8;
                self.paint(x, y, size, size, |c| *c = cell);
                return Ok(());
            }
            within = self.ask(How::By(PRED_MODE), 13, q(0));
        }
        let part = if !within || log == self.s.least {
            self.part(within, log, q(0))
        } else {
            0
        };
        cell.part = part as u8;
        let mut block = Block {
            x,
            y,
            within,
            four: false,
            split: false,
            deepest: 0,
            lossless,
            modes: [1; 4],
            chroma: 1,
            size: log,
        };
        let mut coded = true;
        if within {
            block.four = part == 3;
            let samples = self
                .s
                .plain
                .filter(|p| part == 0 && (p.least..=p.most).contains(&log));
            if let Some(p) = samples {
                if self.f.end() {
                    let half = if self.s.chroma {
                        2 * size * size / 4
                    } else {
                        0
                    };
                    let bits = size * size * p.bits[0] as usize + half * p.bits[1] as usize;
                    self.f.plain(&mut vec![0; bits.div_ceil(8)])?;
                    cell.kind = SAMPLES;
                    self.paint(x, y, size, size, |c| *c = cell);
                    return Ok(());
                }
            }
            self.paint(x, y, size, size, |c| *c = cell);
            self.directions(&mut block);
            block.deepest = self.s.splits[1] + u32::from(block.four);
        } else {
            let merged = self.parts(x, y, size, part, &mut cell)?;
            self.paint(x, y, size, size, |c| *c = cell);
            if !(part == 0 && merged) {
                let far = u32::from(cell.far) | u32::from(merged) << 4 | (part as u32) << 5;
                let mut q = q(0);
                q[0] |= far << 12;
                coded = self.ask(How::By(ROOT), 14, q);
            }
            block.split = self.s.splits[0] == 0 && part != 0;
            block.deepest = self.s.splits[0];
        }
        if coded {
            self.transform(&block, (x, y), (x, y), log, 0, 0, [true; 2])?;
        }
        Ok(())
    }

    /// Which of the merges it is.
    fn merge(&mut self, left: Cell, up: Cell, base: u32) -> u32 {
        let around = u32::from(left.merge) | u32::from(up.merge) << 3;
        let kinds = u32::from(left.kind) | u32::from(up.kind) << 3;
        let mut n = 0;
        while n + 1 < self.h.merges {
            let how = if n == 0 {
                How::By(MERGE_INDEX)
            } else {
                How::Even
            };
            let q = [
                n | base << 3,
                n | around << 3,
                n | kinds << 3 | base << 9,
                n | kinds << 3 | around << 9,
                n,
                n | u32::from(left.merge) << 3 | u32::from(left.kind) << 6,
            ];
            if !self.ask(how, 15, q) {
                break;
            }
            n += 1;
        }
        n
    }

    /// How the block is cut into parts: 0 not at all, 1 across, 2 along, 3
    /// both, 4 to 7 unevenly.
    fn part(&mut self, within: bool, log: u32, q: [u32; 6]) -> usize {
        let id = 16 + 3 * usize::from(within);
        if self.ask(How::By(PART), id, q) {
            return 0;
        }
        if within {
            return 3;
        }
        if log == self.s.least {
            return if self.ask(How::By(PART + 1), id + 1, q) {
                1
            } else if log == 3 || self.ask(How::By(PART + 2), id + 2, q) {
                2
            } else {
                3
            };
        }
        let across = self.ask(How::By(PART + 1), id + 1, q);
        if !self.s.uneven || self.ask(How::By(PART + 3), 20 + usize::from(across), q) {
            return 2 - usize::from(across);
        }
        let second = self.ask(How::Even, 22 + usize::from(across), q);
        4 + 2 * usize::from(!across) + usize::from(second)
    }

    /// The directions the samples are foretold from.
    fn directions(&mut self, block: &mut Block) {
        let count = if block.four { 4 } else { 1 };
        let size = (1usize << block.size) >> usize::from(block.four);
        let place = |k: usize| (block.x + (k & 1) * size, block.y + (k >> 1) * size);
        let base = block.size | u32::from(block.four) << 3;
        let mut likely = [false; 4];
        for (k, v) in likely.iter_mut().enumerate().take(count) {
            let (x, y) = place(k);
            let [l, u, p] = self.near(x, y);
            let (l, u, p) = (mode_kind(l), mode_kind(u), mode_kind(p));
            *v = self.ask(
                How::By(LIKELY_MODE),
                24,
                [
                    base | (k as u32) << 4,
                    base | l << 4 | u << 8,
                    l | u << 4 | p << 8,
                    base | p << 4,
                    l << 4 | u << 8 | u32::from(k > 0) << 12,
                    0,
                ],
            );
        }
        for k in 0..count {
            let (x, y) = place(k);
            let [left, up, past] = self.near(x, y);
            let a = left.mode;
            // What lies above the coding tree block is not remembered.
            let b = if y & ((1 << self.s.tree) - 1) == 0 {
                1
            } else {
                up.mode
            };
            let mut near = if a != b {
                let c = if a != 0 && b != 0 {
                    0
                } else if a != 1 && b != 1 {
                    1
                } else {
                    26
                };
                [a, b, c]
            } else if a < 2 {
                [0, 1, 26]
            } else {
                [a, 2 + (a + 29) % 32, 2 + (a - 2 + 1) % 32]
            };
            let around = u32::from(a) | u32::from(b) << 6;
            let mode = if likely[k] {
                let q = [
                    around,
                    u32::from(a == b) | u32::from(a > 1) << 1 | u32::from(b > 1) << 2 | base << 4,
                    u32::from(past.mode),
                    u32::from(a),
                    u32::from(b),
                    0,
                ];
                if !self.ask(How::Even, 25, q) {
                    near[0]
                } else if !self.ask(How::Even, 26, q) {
                    near[1]
                } else {
                    near[2]
                }
            } else {
                let mut v = 1u32;
                for _ in 0..5 {
                    let q = [
                        v | base << 6,
                        v | around << 6,
                        v | u32::from(a) << 6,
                        v | u32::from(b) << 6,
                        v | u32::from(past.mode) << 6,
                        v,
                    ];
                    v = v << 1 | u32::from(self.ask(How::Even, 27, q));
                }
                near.sort_unstable();
                near.into_iter()
                    .fold((v - 32) as u8, |v, n| v + u8::from(v >= n))
            };
            block.modes[k] = mode;
            self.paint(x, y, size, size, |c| c.mode = mode);
        }
        if self.s.chroma {
            let luma = block.modes[0];
            let q = [base, u32::from(luma), u32::from(luma) | base << 6, 0, 0, 0];
            block.chroma = if self.ask(How::By(CHROMA_MODE), 28, q) {
                let q = q.map(|q| q << 2);
                let one = u32::from(self.ask(How::Even, 29, q));
                let q = q.map(|q| q | 2 | one);
                let two = usize::from(self.ask(How::Even, 29, q));
                match [0, 26, 10, 1][(one as usize) << 1 | two] {
                    m if m == luma => 34,
                    m => m,
                }
            } else {
                luma
            };
        }
    }

    /// The parts of a block that is foretold from other pictures; whether the
    /// last of them was merged.
    fn parts(
        &mut self,
        x: usize,
        y: usize,
        size: usize,
        part: usize,
        cell: &mut Cell,
    ) -> Res<bool> {
        let (half, less) = (size / 2, size / 4);
        let all: &[(usize, usize, usize, usize)] = &match part {
            0 => [(0, 0, size, size); 4],
            1 => [
                (0, 0, size, half),
                (0, half, size, half),
                (0, 0, 0, 0),
                (0, 0, 0, 0),
            ],
            2 => [
                (0, 0, half, size),
                (half, 0, half, size),
                (0, 0, 0, 0),
                (0, 0, 0, 0),
            ],
            3 => [
                (0, 0, half, half),
                (half, 0, half, half),
                (0, half, half, half),
                (half, half, half, half),
            ],
            4 => [
                (0, 0, size, less),
                (0, less, size, size - less),
                (0, 0, 0, 0),
                (0, 0, 0, 0),
            ],
            5 => [
                (0, 0, size, size - less),
                (0, size - less, size, less),
                (0, 0, 0, 0),
                (0, 0, 0, 0),
            ],
            6 => [
                (0, 0, less, size),
                (less, 0, size - less, size),
                (0, 0, 0, 0),
                (0, 0, 0, 0),
            ],
            _ => [
                (0, 0, size - less, size),
                (size - less, 0, less, size),
                (0, 0, 0, 0),
                (0, 0, 0, 0),
            ],
        };
        let count = [1, 2, 2, 4, 2, 2, 2, 2][part];
        let mut merged = false;
        for (k, &(dx, dy, w, h)) in all.iter().enumerate().take(count) {
            let mut one = *cell;
            one.part = part as u8;
            merged = self.motion(x + dx, y + dy, w, h, k, &mut one)?;
            self.paint(x + dx, y + dy, w, h, |c| *c = one);
            cell.far = cell.far.max(one.far);
            cell.merge = one.merge;
            cell.kind = one.kind;
        }
        Ok(merged)
    }

    /// How one part moves; whether it was merged.
    fn motion(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        k: usize,
        cell: &mut Cell,
    ) -> Res<bool> {
        let [left, up, past] = self.near(x, y);
        let shape = step((w * h / 16) as u32) | (k as u32) << 4 | u32::from(w > h) << 6;
        let kinds = u32::from(left.kind) | u32::from(up.kind) << 3;
        let fars = u32::from(left.far) | u32::from(up.far) << 4;
        let q = [
            shape,
            shape | kinds << 7,
            kinds | u32::from(past.kind) << 6,
            shape | fars << 7,
            kinds | fars << 6,
            u32::from(cell.part) | u32::from(cell.depth) << 3 | kinds << 6,
        ];
        if self.ask(How::By(MERGE), 30, q) {
            cell.kind = MERGED;
            cell.merge = self.merge(left, up, shape) as u8;
            return Ok(true);
        }
        cell.kind = MOVED;
        // 1: the first list, 2: the second, 3: both.
        let lists = if self.h.kind != Kind::B {
            1
        } else {
            let depth = usize::from(cell.depth);
            if w + h != 12 && self.ask(How::By(LISTS + depth), 31, q) {
                3
            } else {
                1 + u32::from(self.ask(How::By(LISTS + 4), 32, q))
            }
        };
        let mut far = 0;
        for l in 0..2 {
            if lists >> l & 1 == 0 {
                continue;
            }
            let most = self.h.refs[l] - 1;
            let mut n = 0;
            while n < most {
                let how = if n < 2 {
                    How::By(REFERENCE + n as usize)
                } else {
                    How::Even
                };
                let id = n | (l as u32) << 4 | lists << 5;
                let q = [id, id | shape << 7, id | kinds << 7, n, id | most << 7, 0];
                if !self.ask(how, 33, q) {
                    break;
                }
                n += 1;
            }
            let far_now = if l == 1 && self.h.one_motion && lists == 3 {
                0
            } else {
                self.difference([left, up], (l as u32) | lists << 1 | n.min(3) << 3)?
            };
            far = far.max(far_now);
            let near = u32::from(left.merge >> 4) | u32::from(up.merge >> 4) << 2;
            let id = l as u32 | lists << 1;
            let q = [
                id,
                id | near << 3,
                id | step(far_now) << 3,
                id | shape << 3,
                0,
                0,
            ];
            let second = self.ask(How::By(CANDIDATE), 34, q);
            cell.merge = 16 << u8::from(second);
        }
        cell.far = step(far) as u8;
        Ok(false)
    }

    /// How far a motion goes off from where it was expected.
    fn difference(&mut self, [left, up]: [Cell; 2], id: u32) -> Res<u32> {
        let near = u32::from(left.far) | u32::from(up.far) << 4;
        let (mut some, mut more) = ([false; 2], [false; 2]);
        for a in 0..2 {
            let v = a as u32 | u32::from(some[0]) << 1;
            let q = [
                v | id << 2,
                v | near << 2,
                v | near << 2 | id << 10,
                v,
                0,
                0,
            ];
            some[a] = self.ask(How::By(MOTION_0), 35, q);
        }
        for a in 0..2 {
            if some[a] {
                let v = a as u32 | u32::from(some[1 - a]) << 1 | u32::from(more[0]) << 2;
                let q = [
                    v | id << 3,
                    v | near << 3,
                    v | near << 3 | id << 11,
                    v,
                    0,
                    0,
                ];
                more[a] = self.ask(How::By(MOTION_1), 36, q);
            }
        }
        let mut all = 0;
        let mut first = 0;
        for a in 0..2 {
            if !some[a] {
                continue;
            }
            let mut v = 1;
            if more[a] {
                // One in the Exp-Golomb code of the first order.
                let mut n = 1u32;
                let base = a as u32 | first << 1 | u32::from(some[1 - a]) << 5;
                while {
                    let q = [
                        n | base << 5,
                        n | near << 5,
                        n | (near ^ near >> 5) << 5 | base << 13,
                        n,
                        n | id << 5,
                        n | u32::from(left.far.max(up.far)) << 5 | (a as u32) << 9,
                    ];
                    self.ask(How::Even, 37, q)
                } {
                    n += 1;
                    if n > 16 {
                        return Err(Bad("motion"));
                    }
                }
                let mut rest = 1u32;
                for i in 0..n {
                    let one = if i < 2 {
                        let q = [n | rest << 5, n | rest << 5 | base << 8, 0, 0, 0, 0];
                        self.ask(How::Even, 38, q)
                    } else {
                        self.f.even()
                    };
                    rest = rest << 1 | u32::from(one);
                }
                v = rest;
            }
            let q = [a as u32 | id << 1, step(v) | (a as u32) << 4, 0, 0, 0, 0];
            self.ask(How::Even, 39, q);
            all += v;
            first = step(v);
        }
        Ok(all)
    }

    /// The transform blocks of a coding block. `coded` says what the block
    /// above says of the chroma.
    fn transform(
        &mut self,
        b: &Block,
        (x, y): (usize, usize),
        base: (usize, usize),
        log: u32,
        depth: u32,
        nth: usize,
        above: [bool; 2],
    ) -> Res<()> {
        let [left, up, past] = self.near(x, y);
        let around = |c: usize| {
            [left, up, past].map(|o| {
                if o.kind == NOWHERE {
                    16
                } else {
                    u32::from(o.energy[c])
                }
            })
        };
        let kind = u32::from(b.within) | (depth.min(3)) << 1 | log << 3;
        let sizes = u32::from(left.tb) | u32::from(up.tb) << 3 | u32::from(past.tb) << 6;
        let may = log <= self.s.most_tb
            && log > self.s.least_tb
            && depth < b.deepest
            && !(b.four && depth == 0);
        let split = if may {
            let [l, u, p] = around(0);
            self.ask(
                How::By(SPLIT_TREE + 5 - log as usize),
                40,
                [
                    kind | b.size << 6,
                    kind | sizes << 6,
                    kind | l << 6 | u << 11,
                    kind | p << 6 | u32::from(past.tb) << 11,
                    kind | step(l + u + p) << 6 | u32::from(b.modes[0]) << 10,
                    kind | (u32::from(left.tb) | u32::from(up.tb) << 3) << 6,
                ],
            )
        } else {
            log > self.s.most_tb || (depth == 0 && (b.four || b.split))
        };
        let mut coded = above;
        if !self.s.chroma {
            coded = [false; 2];
        } else if log > 2 {
            for c in 0..2 {
                let [l, u, p] = around(c + 1);
                let id = kind | (c as u32) << 6 | u32::from(c == 1 && coded[0]) << 7;
                let id = id | u32::from(split) << 8;
                let q = [
                    id,
                    id | l << 9 | u << 14,
                    id | p << 9,
                    id | step(l + u + p) << 9,
                    id | u32::from(b.modes[0]) << 9,
                    id | u32::from(l > 0) << 9 | u32::from(u > 0) << 10 | u32::from(p > 0) << 11,
                ];
                coded[c] = above[c] && self.ask(How::By(CODED_CHROMA + depth as usize), 41, q);
            }
        }
        if split {
            let half = (1usize << log) >> 1;
            let to = [(x, y), (x + half, y), (x, y + half), (x + half, y + half)];
            for (k, to) in to.into_iter().enumerate() {
                self.transform(b, to, (x, y), log - 1, depth + 1, k, coded)?;
            }
            return Ok(());
        }
        let chroma = coded[0] || coded[1];
        let luma = if b.within || depth > 0 || chroma {
            let [l, u, p] = around(0);
            let id = kind | u32::from(coded[0]) << 6 | u32::from(coded[1]) << 7;
            let q = [
                id,
                id | l << 8 | u << 13,
                id | p << 8,
                id | step(l + u + p) << 8 | (nth as u32) << 12,
                id | u32::from(b.modes[nth & if b.four { 3 } else { 0 }]) << 8,
                id | sizes << 8,
            ];
            self.ask(How::By(CODED_LUMA + usize::from(depth == 0)), 42, q)
        } else {
            true
        };
        let size = 1usize << log;
        self.paint(x, y, size, size, |c| c.tb = log as u8);
        if !luma && !chroma {
            return Ok(());
        }
        if self.p.coarseness.is_some() && !self.told {
            self.coarser(kind);
            self.told = true;
        }
        if luma {
            let part = |a: usize, b: usize, at: usize| usize::from(a >= b + at);
            let half = (1usize << b.size) >> 1;
            let k = part(y, b.y, half) << 1 | part(x, b.x, half);
            let mode = b.modes[if b.four { k } else { 0 }];
            let e = self.levels(b, (x, y), log, 0, mode)?;
            self.paint(x, y, size, size, |v| v.energy[0] = e);
        }
        let (at, small) = if log > 2 {
            ((x, y), log - 1)
        } else {
            (base, 2)
        };
        if log > 2 || nth == 3 {
            for c in 0..2 {
                if coded[c] {
                    let e = self.levels(b, at, small, c + 1, b.chroma)?;
                    let size = 2usize << small;
                    self.paint(at.0, at.1, size, size, |v| v.energy[c + 1] = e);
                }
            }
        }
        Ok(())
    }

    /// How much coarser than the last this group of blocks is.
    fn coarser(&mut self, kind: u32) {
        let last = self.delta;
        let mut n = 0;
        while n < 5 {
            let how = How::By(QP_DELTA + usize::from(n > 0));
            let q = [n, n | last << 3, n | kind << 3, 0, 0, 0];
            if !self.ask(how, 43, q) {
                break;
            }
            n += 1;
        }
        if n == 5 {
            let mut k = 0;
            while k < 16 && self.ask(How::Even, 44, [k, 0, 0, 0, 0, 0]) {
                k += 1;
            }
            for _ in 0..k {
                self.f.even();
            }
        }
        let below = n > 0 && self.ask(How::Even, 45, [last, n | last << 3, 0, 0, 0, 0]);
        self.delta = n << 1 | u32::from(below);
    }

    /// The levels of a transform block; gives how much there was, in steps.
    fn levels(
        &mut self,
        b: &Block,
        (x, y): (usize, usize),
        log: u32,
        c: usize,
        mode: u8,
    ) -> Res<u8> {
        let chroma = c > 0;
        let kind = (log - 2) | u32::from(chroma) << 2 | u32::from(b.within) << 3;
        let [left, up, past] = self.near(x, y);
        let e = |o: Cell| {
            if o.kind == NOWHERE {
                16
            } else {
                u32::from(o.energy[c])
            }
        };
        let (el, eu, ep) = (e(left), e(up), e(past));
        let mine = self.now.cells[(y >> 2) * self.width + (x >> 2)].energy;
        // The first chroma knows the luma, the second the first.
        let es = if c == 0 { 17 } else { u32::from(mine[c - 1]) };
        let way = if b.within { u32::from(mode) } else { 40 };
        if self.p.untransformed && !b.lossless && log == 2 {
            let q = [
                kind,
                kind | el << 4 | eu << 9,
                kind | way << 4,
                kind | es << 4,
                0,
                0,
            ];
            self.ask(How::By(UNTRANSFORMED + usize::from(chroma)), 46, q);
        }
        let (from, shift) = if chroma {
            (15, log - 2)
        } else {
            (3 * (log - 2) + ((log - 1) >> 2), (log + 1) >> 2)
        };
        let most = (log << 1) - 1;
        let order = if b.within && (log == 2 || (log == 3 && !chroma)) {
            match mode {
                6..=14 => 2,
                22..=30 => 1,
                _ => 0,
            }
        } else {
            0
        };
        let mut last = [0u32; 2];
        for a in 0..2 {
            let other = if a == 1 { last[0] + 1 } else { 0 };
            let mut n = 0;
            while n < most {
                let base = n | kind << 4;
                let q = [
                    base | other << 8,
                    base | el << 8 | eu << 13,
                    base | ep << 8 | es << 13,
                    base | way << 8 | other << 14,
                    base | other << 8 | (el + eu).div_ceil(2) << 12 | ep << 17,
                    base | other << 8 | es << 12 | (c as u32) << 17,
                ];
                let how = How::By(LAST[a] + (from + (n >> shift)) as usize);
                if !self.ask(how, 47 + a, q) {
                    break;
                }
                n += 1;
            }
            last[a] = n;
        }
        for a in 0..2 {
            if last[a] > 3 {
                let n = last[a];
                let bits = (n >> 1) - 1;
                let mut rest = 1u32;
                for i in 0..bits {
                    let one = if i == 0 {
                        let q = [n | (a as u32) << 4 | kind << 5, n, 0, 0, 0, 0];
                        self.ask(How::Even, 49, q)
                    } else {
                        self.f.even()
                    };
                    rest = rest << 1 | u32::from(one);
                }
                last[a] = (1 << bits) * (2 + (n & 1)) + rest - (1 << bits);
            }
        }
        if order == 2 {
            last.swap(0, 1);
        }
        let last = [last[0] as usize, last[1] as usize];
        let groups: &[u8] = match log {
            2 => &ONE,
            3 => &TWO[order],
            4 => &FOUR[0],
            _ => &EIGHT,
        };
        let within = &FOUR[order];
        let find = |all: &[u8], x: usize, y: usize| {
            all.iter()
                .position(|&p| usize::from(p) == y << 4 | x)
                .unwrap_or(0)
        };
        let end = find(groups, last[0] >> 2, last[1] >> 2);
        let from_n = find(within, last[0] & 3, last[1] & 3);
        // What was read of the block, two more on every side: a row is 34.
        let mut m = [0u8; 34 * 34];
        let mut coded = [false; 9 * 9];
        let mut sums = [0u16; 9 * 9];
        let mut total = 0u32;
        let mut spent = 1usize;
        let energy = (el.min(15) + eu.min(15)).div_ceil(2);
        let all = (el.min(15) + eu.min(15) + 2 * ep.min(15) + 2) / 4;
        let qp = (self.h.qp.max(0) / 3) as u32;
        for i in (0..=end).rev() {
            let (xs, ys) = (usize::from(groups[i] & 15), usize::from(groups[i] >> 4));
            let g = ys * 9 + xs;
            let (right, below) = (coded[g + 1], coded[g + 9]);
            let (sr, sb) = (step(u32::from(sums[g + 1])), step(u32::from(sums[g + 9])));
            let slant = ((xs + ys) as u32).min(7);
            let mut full = true;
            if i < end && i > 0 {
                let how = How::By(GROUP + usize::from(right || below) + 2 * usize::from(chroma));
                let q = [
                    kind | u32::from(right) << 4 | u32::from(below) << 5,
                    kind | sr << 4 | sb << 8,
                    kind | (groups[i] as u32) << 4,
                    kind | el << 4 | eu << 9 | slant << 14,
                    kind | ep << 4 | es << 9 | slant << 14,
                    kind | step(total) << 4 | slant << 8 | ((end - i) as u32).min(15) << 11,
                ];
                full = self.ask(how, 50, q);
            }
            coded[g] = full;
            if !full {
                continue;
            }
            let pattern = usize::from(right) | usize::from(below) << 1;
            let mut infer = i < end && i > 0;
            let mut found = [0u8; 16];
            let mut count = 0usize;
            let mut hist = 1u32;
            let start = if i == end {
                found[0] = from_n as u8;
                count = 1;
                let p = usize::from(within[from_n]);
                let (cx, cy) = (xs * 4 + (p & 15), ys * 4 + (p >> 4));
                m[cy * 34 + cx] = 1;
                from_n
            } else {
                16
            };
            for n in (0..start).rev() {
                if n == 0 && infer {
                    // Something must stand here.
                    found[count] = 0;
                    count += 1;
                    m[ys * 4 * 34 + xs * 4] = 1;
                    break;
                }
                let p = usize::from(within[n]);
                let (px, py) = (p & 15, p >> 4);
                let (cx, cy) = (xs * 4 + px, ys * 4 + py);
                let own = if log == 2 {
                    usize::from(PLACES_4[py * 4 + px])
                } else if cx + cy == 0 {
                    0
                } else {
                    let v = match pattern {
                        0 => [2, 1, 1, 0, 0, 0, 0][px + py],
                        1 => [2, 1, 0, 0][py],
                        2 => [2, 1, 0, 0][px],
                        _ => 2,
                    };
                    if chroma {
                        v + if log == 3 { 9 } else { 12 }
                    } else {
                        let v = v + 3 * usize::from(i > 0);
                        v + match (log, order) {
                            (3, 0) => 9,
                            (3, _) => 15,
                            _ => 21,
                        }
                    }
                } + if chroma { 27 } else { 0 };
                let at = cy * 34 + cx;
                let one = if F::LEARNS {
                    let near = [m[at + 1], m[at + 34], m[at + 35], m[at + 2], m[at + 68]];
                    let near = near.map(u32::from);
                    let sum = near[0] + near[1] + near[2] + near[3] + near[4];
                    let small = near[0].min(3)
                        | near[1].min(3) << 2
                        | near[2].min(3) << 4
                        | near[3].min(2) << 6
                        | near[4].min(2) << 8;
                    let have = (count as u32).min(15);
                    let id = 1 << 28 | kind;
                    let q = [
                        id | (own as u32) << 4 | have.min(7) << 10,
                        id | (groups[i] as u32) << 4,
                        id | step(sum) << 4 | (near[0] + near[1]).min(7) << 8,
                        id & !3 | small << 4,
                        id | have << 4 | (pattern as u32) << 8 | u32::from(i == end) << 10,
                        id | el << 4 | eu << 9 | slant << 14,
                        id | ep << 4 | sum.min(7) << 9 | slant << 12,
                        id | es << 4 | slant << 9 | (c as u32) << 12 | sum.min(3) << 14,
                        id | sr << 4 | sb << 8 | sum.min(3) << 12,
                        id | step(total) << 4 | ((end - i) as u32).min(7) << 8 | have.min(3) << 11,
                        id | way << 4 | sum.min(3) << 10 | slant.min(3) << 12,
                        id | (own as u32) << 4 | all << 10,
                        id | (groups[i] as u32) << 4 | sum.min(5) << 11,
                        id | (hist & 63) << 4 | (pattern as u32) << 10,
                        id | (groups[i] as u32) << 4 | all << 11,
                    ];
                    let sets = [
                        own | (sum.min(3) as usize) << 6,
                        (kind as usize) << 4 | n | 256,
                        (step(sum) as usize) << 4 | energy as usize | 512,
                    ];
                    self.level(How::By(PLACE + own), n, q, sets)
                } else {
                    self.f.level(How::By(PLACE + own), &[0; LEVEL], 0, [0; 3])
                };
                hist = hist << 1 | u32::from(one);
                if one {
                    found[count] = n as u8;
                    count += 1;
                    m[at] = 1;
                    infer = false;
                }
            }
            if count == 0 {
                continue;
            }
            // How large they are.
            let set = if i == 0 || chroma { 0 } else { 2 } + usize::from(i != end && spent == 0);
            spent = 1;
            let mut large: Option<usize> = None;
            let mut sizes = [1u32; 16];
            let around = |m: &[u8; 34 * 34], k: usize| {
                let p = usize::from(within[usize::from(found[k])]);
                let at = (ys * 4 + (p >> 4)) * 34 + xs * 4 + (p & 15);
                let near = [m[at + 1], m[at + 34], m[at + 35], m[at + 2], m[at + 68]];
                (at, near.map(u32::from))
            };
            let mut above = 0u32;
            let mut runs = 1u32;
            for k in 0..count.min(8) {
                let ctx = ABOVE_1 + set * 4 + spent + if chroma { 16 } else { 0 };
                let (at, near) = around(&m, k);
                let one = if F::LEARNS {
                    let sum = near.iter().sum::<u32>();
                    let small = near[0].min(4)
                        | near[1].min(4) << 3
                        | near[2].min(4) << 6
                        | near[3].min(3) << 9
                        | near[4].min(3) << 11;
                    let n = u32::from(found[k]);
                    let (k, many) = (k as u32, count as u32);
                    let id = 2 << 28 | kind;
                    let q = [
                        id | (set as u32) << 4 | (spent as u32) << 6 | many << 8,
                        id | (groups[i] as u32) << 4 | n << 11,
                        id | step(sum) << 4 | above << 8,
                        id & !3 | small << 4,
                        id | many << 4 | above << 8 | k << 12,
                        id | el << 4 | eu << 9 | above.min(2) << 14,
                        id | ep << 4 | many << 9,
                        id | es << 4 | many.min(7) << 9 | (c as u32) << 12,
                        id | sr << 4 | sb << 8 | above.min(3) << 12,
                        id | step(total) << 4 | slant << 8 | above.min(3) << 11,
                        id | way << 4 | slant.min(3) << 10 | n << 12,
                        id | ((ctx - ABOVE_1) as u32) << 4 | all << 9,
                        id | (groups[i] as u32) << 4 | n << 11 | sum.min(7) << 15,
                        id | runs << 4,
                        id | qp << 4 | all << 9 | k.min(3) << 13,
                    ];
                    let node = k as usize | usize::from(i == 0) << 3;
                    let sets = [
                        (ctx - ABOVE_1) | 128,
                        (kind as usize) << 4 | node | 512,
                        (step(sum) as usize) << 4 | energy as usize | 256,
                    ];
                    self.level(How::By(ctx), node, q, sets)
                } else {
                    self.f.level(How::By(ctx), &[0; LEVEL], 0, [0; 3])
                };
                runs = runs << 1 | u32::from(one);
                if one {
                    sizes[k] = 2;
                    m[at] = 2;
                    above += 1;
                    large = large.or(Some(k));
                    spent = 0;
                } else if spent > 0 && spent < 3 {
                    spent += 1;
                }
            }
            if let Some(k) = large {
                let (at, near) = around(&m, k);
                let ctx = ABOVE_2 + set + if chroma { 4 } else { 0 };
                let sum = near.iter().sum::<u32>();
                let id = 3 << 28 | kind;
                let (many, k0) = (count as u32, k as u32);
                let q = [
                    id | (set as u32) << 4,
                    id | (groups[i] as u32) << 4 | u32::from(found[k]) << 11,
                    id | step(sum) << 4,
                    id | above << 4 | many << 8,
                    id | k0 << 4 | above << 8,
                    id | el << 4 | eu << 9,
                    id | ep << 4,
                    id | es << 4 | (c as u32) << 9,
                    id | sr << 4 | sb << 8,
                    id | step(total) << 4 | slant << 8,
                    id | way << 4,
                    id | all << 4 | (set as u32) << 8,
                    id | u32::from(found[k]) << 4 | sum.min(15) << 8,
                    id | runs << 4,
                    id | qp << 4 | all << 9,
                ];
                let sets = [
                    set | usize::from(chroma) << 2 | 192,
                    kind as usize | 1024,
                    (step(sum) as usize) << 4 | energy as usize | 768,
                ];
                if self.level(How::By(ctx), 0, q, sets) {
                    sizes[k] = 3;
                    m[at] = 3;
                }
            }
            let (high, low) = (usize::from(found[0]), usize::from(found[count - 1]));
            let hidden = self.p.hides_signs && !b.lossless && high - low > 3;
            for _ in 0..count - usize::from(hidden) {
                self.f.even();
            }
            // What is left of them.
            let mut rice = 0u32;
            let mut before = 0u32;
            for k in 0..count {
                let least = if k >= 8 {
                    1
                } else if large == Some(k) {
                    3
                } else {
                    2
                };
                if sizes[k] < least {
                    continue;
                }
                let (at, near) = around(&m, k);
                let sum = near.iter().sum::<u32>();
                let rest = self.rest(
                    rice,
                    least,
                    sum,
                    [kind, energy, ep, es, all, runs, before],
                    k as u32,
                )?;
                before = step(rest);
                sizes[k] = least + rest;
                m[at] = sizes[k].min(255) as u8;
                if sizes[k] > 3 << rice {
                    rice = (rice + 1).min(4);
                }
            }
            let sum: u32 = sizes[..count].iter().map(|s| (*s).min(4_000)).sum();
            sums[g] = sum as u16;
            total += sum;
        }
        // For a side of four samples, as many as there are.
        Ok(step((total * 4) >> log) as u8)
    }

    #[inline(always)]
    fn level(&mut self, how: How, node: usize, q: [u32; LEVEL], sets: [usize; 3]) -> bool {
        let mut at = [0u32; LEVEL];
        if F::LEARNS {
            for i in 0..LEVEL {
                at[i] = spread(i as u32, q[i]);
            }
        }
        self.f.level(how, &at, node, sets)
    }

    /// What a level is above what was said of it: a run of ones, and bits.
    fn rest(&mut self, rice: u32, least: u32, sum: u32, around: [u32; 7], k: u32) -> Res<u32> {
        let [kind, energy, ep, es, all, runs, before] = around;
        let (small, size) = (kind >> 2, step(sum));
        let ask = |part: u32, v: u32| {
            let id = part << 28 | rice << 4;
            [
                id | kind,
                id | least << 7 | size << 9 | v << 13,
                id | small | energy << 7 | v << 13,
                id | small | ep << 7 | v << 13,
                id | small | es << 7 | v << 13,
                id | small | size << 7 | energy << 11 | v << 15,
                id | small | k << 7 | v << 13,
                id | v << 13,
                id | kind | least << 7 | v << 13,
                id | small | sum.min(63) << 7 | v << 13,
                id | small | step(energy + ep.min(15)) << 7 | size << 11 | v << 15,
                id | small | before << 7 | v << 13,
                id | small | before << 7 | all << 11 | v << 15,
                id | kind | runs << 7 | v << 17,
                id | kind | all << 7 | v << 13,
            ]
        };
        let mut run = 0u32;
        loop {
            let node = run.min(15) as usize;
            let sets = [
                node | (rice as usize) << 4 | 128,
                (size as usize) << 4 | node | 1536,
                (energy as usize) << 4 | node,
            ];
            if !self.level(How::Even, node, ask(4, 0), sets) {
                break;
            }
            run += 1;
            if run > 24 {
                return Err(Bad("level"));
            }
        }
        let (base, bits) = if run <= 3 {
            (run << rice, rice)
        } else {
            (((1 << (run - 3)) + 2) << rice, run - 3 + rice)
        };
        let mut rest = 1u32;
        for i in 0..bits {
            let one = if i < 2 {
                let node = (rest as usize & 3) | (run.min(3) as usize) << 2;
                let sets = [node | 224, node | 1792, node | 256];
                self.level(How::Even, node, ask(5, run.min(7)), sets)
            } else {
                self.f.even()
            };
            rest = rest << 1 | u32::from(one);
        }
        Ok(base + rest - (1 << bits))
    }
}

/// A direction in ten kinds.
fn mode_kind(c: Cell) -> u32 {
    if c.kind != WITHIN {
        return 8 + u32::from(c.kind & 1);
    }
    match c.mode {
        0 | 1 => u32::from(c.mode),
        10 => 2,
        26 => 3,
        2..=9 => 4,
        11..=17 => 5,
        18..=25 => 6,
        _ => 7,
    }
}

// --- the whole film --------------------------------------------------------------------

/// What a payload of this kind begins with, by what stands before its slices.
const START: [(Behind, [u8; 2]); 2] = [(Behind::Length, [6, 3]), (Behind::Code, [6, 4])];

/// So many different records a file has at most.
const MOST_RECORDS: usize = 64;

/// The parameter sets of a file: of its `hvcC` boxes; where it has none, of
/// the same records without a name, or else those behind start codes.
///
/// Convenience: the parameter sets of a HEVC film, inside the crate.
pub(crate) fn sets_of(file: &[u8]) -> Vec<Sets> {
    let mut all: Vec<Sets> = Vec::new();
    let mut add = |sets: Option<Sets>| {
        if let Some(s) = sets {
            if all.len() < MOST_RECORDS && !all.iter().any(|o| o.record == s.record) {
                all.push(s);
            }
        }
    };
    let mut found = false;
    for (i, _) in file.windows(4).enumerate().filter(|w| w.1 == b"hvcC") {
        add(Sets::of(&file[i + 4..]));
        found = true;
    }
    if !found {
        // The record's first array, and the head of the unit in it.
        let named = |b: &[u8]| {
            b[0] == 1 && b[13] >= 0xF0 && b[15] >= 0xFC && b[16] >= 0xFC && b[23] & 0x3F == 32
        };
        for (i, _) in file.windows(24).enumerate().filter(|w| named(w.1)) {
            add(Sets::of(&file[i..]));
            found = true;
        }
    }
    if !found {
        let mut record = vec![1; 21];
        record.extend([3, 0]);
        let mut known: Vec<&[u8]> = Vec::new();
        let mut i = stop(file, 0);
        while let Some(&head) = file.get(i + 3) {
            if file[i + 2] == 1 && matches!(head, 66 | 68) {
                let nal = &file[i + 3..stop(file, i + 3)];
                if known.len() < MOST_RECORDS && nal.len() < 1 << 12 && !known.contains(&nal) {
                    known.push(nal);
                    record[22] += 1;
                    record.extend([head >> 1, 0, 1, (nal.len() >> 8) as u8, nal.len() as u8]);
                    record.extend_from_slice(nal);
                }
            }
            i = stop(file, i + 1);
        }
        add(Sets::of(&record));
    }
    all
}

/// When pictures are shown, counted on over the whole film.
#[derive(Default, Clone)]
struct Clock {
    base: i64,
    high: i64,
    last: i64,
    most: i64,
}

impl Clock {
    fn next(&mut self, h: &Head, s: &Sps) -> i64 {
        let (span, low) = (1i64 << s.poc_bits, i64::from(h.poc));
        if h.anew {
            self.base = self.most + 2;
            (self.high, self.last) = (0, 0);
        }
        let mut high = self.high;
        if low < self.last && self.last - low >= span / 2 {
            high += span;
        } else if low > self.last && low - self.last > span / 2 {
            high -= span;
        }
        if h.counts {
            (self.high, self.last) = (high, low);
        }
        let time = self.base + high + low;
        self.most = self.most.max(time);
        time
    }
}

/// What a reader knows of a slice before its decisions.
struct Known {
    h: Head,
    /// Whose parameter sets it goes by, and which of them.
    sets: usize,
    s: usize,
    p: usize,
    /// Where its head stands, the unit's two bytes first.
    at: usize,
    tail: Tail,
    time: i64,
    turn: bool,
}

/// The head of a slice from its bytes and more.
fn read_head(b: &[u8], sets: &Sets) -> Option<(Head, usize, usize)> {
    let unit = [*b.first()?, *b.get(1)?];
    let few = b.get(2..)?;
    // Where nothing follows, the reader would take the last one for the end.
    let few = [&few[..few.len().min(1_022)], &[0x80; 8]].concat();
    let (h, s, p) = head(&few, unit, sets).ok()?;
    (is_slice(unit) && h.bytes + 2 <= b.len()).then_some((h, s, p))
}

/// The slices of a film from what is no slice: `told` says where they stood.
fn known(rest: &[u8], told: &[u8], count: usize, all: &[Sets]) -> Option<Vec<Known>> {
    let mut told = told;
    let mut out: Vec<Known> = Vec::new();
    let mut clocks = vec![(Clock::default(), 0i64); all.len()];
    let mut at = 0usize;
    for _ in 0..count {
        at = at.checked_add(take_varint(&mut told)?)?;
        let tail = take_varint(&mut told)?;
        let sets = if tail & 2 == 2 {
            take_varint(&mut told)?
        } else {
            0
        };
        let (h, s, p) = read_head(rest.get(at..)?, all.get(sets)?)?;
        let (clock, time) = &mut clocks[sets];
        if h.first {
            *time = clock.next(&h, &all[sets].sps[s]);
        }
        let len = h.bytes + 2;
        out.push(Known {
            turn: h.first,
            h,
            sets,
            s,
            p,
            at,
            tail: Tail {
                odd: tail & 1 == 1,
                zeros: tail >> 2,
            },
            time: *time,
        });
        at += len;
    }
    (told.is_empty() && at <= rest.len()).then_some(out)
}

/// The pictures of one film: the one being read and those read last, with the
/// time each is shown at.
struct Reel {
    of: usize,
    now: Picture,
    time: i64,
    held: Vec<(i64, Picture)>,
    /// Which of them stands nearest.
    near: usize,
}

impl Reel {
    fn new(of: usize, s: &Sps, time: i64) -> Self {
        let blank = Picture::new(s);
        Self {
            of,
            now: blank.clone(),
            time,
            held: vec![(-(1i64 << 40), blank)],
            near: 0,
        }
    }

    fn turn(&mut self, s: &Sps, time: i64) {
        let next = if self.held.len() < 3 {
            Picture::new(s)
        } else {
            self.held.remove(0).1
        };
        let last = std::mem::replace(&mut self.now, next);
        self.held.push((self.time, last));
        self.time = time;
        let away = |k: &usize| ((time - self.held[*k].0).abs(), usize::MAX - *k);
        self.near = (0..self.held.len()).min_by_key(away).unwrap_or(0);
    }
}

/// Walk over the slices of a piece; `each` follows one of them.
fn piece(
    slices: &[Known],
    all: &[Sets],
    mut each: impl FnMut(&Known, &Order, (&mut Picture, &Picture), u32) -> Res<()>,
) -> Res<()> {
    let mut reels: Vec<Option<Reel>> = all.iter().map(|_| None).collect();
    let mut orders: Vec<Vec<Option<Order>>> = all
        .iter()
        .map(|s| s.pps.iter().map(|_| None).collect())
        .collect();
    for (n, k) in slices.iter().enumerate() {
        let sets = &all[k.sets];
        let (s, p) = (&sets.sps[k.s], &sets.pps[k.p]);
        let order = &mut orders[k.sets][k.p];
        if order.is_none() {
            *order = Some(Order::new(s, p).ok_or(Bad("tiles"))?);
        }
        let reel = &mut reels[k.sets];
        match reel {
            Some(r) if r.of == k.s => {
                if k.turn {
                    r.turn(s, k.time);
                }
            }
            _ => *reel = Some(Reel::new(k.s, s, k.time)),
        }
        let (Some(reel), Some(order)) = (reel, order) else {
            return Err(Bad("no picture"));
        };
        let past = &reel.held[reel.near].1;
        each(k, order, (&mut reel.now, past), n as u32 + 1)?;
    }
    Ok(())
}

/// A film whose slices were found and give the same bytes again. Its pieces
/// are written beside each other, each by whoever is free.
pub struct Filming {
    behind: Behind,
    /// Everything that is no slice, and the heads of the slices.
    rest: Vec<u8>,
    told: Vec<u8>,
    sets: Vec<Sets>,
    slices: Vec<Known>,
    /// Where the slices stand in the film.
    units: Vec<Range<usize>>,
    cuts: Vec<usize>,
}

/// A slice that comes back from its decisions: what it is by, the unit as it
/// is written again, and how that ends in the film. By the sets of another
/// film a slice may seem to end anywhere: only what fills its unit counts, or
/// its picture where nothing says how long the unit is.
fn echo(
    nal: &[u8],
    payload: &[u8],
    sets: &Sets,
    orders: &mut [Option<Order>],
    pictures: &mut [Option<(Picture, Picture)>],
    number: u32,
    behind: Behind,
) -> Option<(Head, usize, Tail)> {
    let few = &payload[..payload.len().min(1_024)];
    let few = [few, &[0x80; 8]].concat();
    let (h, s, p) = head(&few, [nal[0], nal[1]], sets).ok()?;
    let (sps, pps) = (&sets.sps[s], &sets.pps[p]);
    if orders[p].is_none() {
        orders[p] = Some(Order::new(sps, pps)?);
    }
    let order = orders[p].as_ref()?;
    let (now, past) = pictures[s].get_or_insert_with(|| (Picture::new(sps), Picture::new(sps)));
    let (start, body) = payload.split_at_checked(h.bytes)?;
    let states = start_states(h.start, h.qp);
    let flow = Echo {
        from: CabacReader::new(body, states),
        to: CabacWriter::new(start.to_vec(), states),
    };
    let done = follow(flow, (sps, pps, &h), order, (now, past), number).ok()?;
    let mut unit = nal[..2].to_vec();
    escape(&done.to.finish(), &mut unit);
    if let Some(tail) = tail_of(nal, &unit) {
        return Some((h, nal.len(), tail));
    }
    let last = *order.by_row.last()? as usize;
    if behind == Behind::Length || now.trees[last].0 != number {
        return None;
    }
    let tail = tail_of(nal.get(..unit.len())?, &unit)?;
    Some((h, unit.len(), tail))
}

impl Filming {
    /// Look for the slices of a film. Nothing where there is none to open.
    #[must_use]
    pub fn new(content: &[u8]) -> Option<Self> {
        let sets = sets_of(content);
        if sets.is_empty() {
            return None;
        }
        let film = |behind| Self::found(content, &sets, behind);
        film(Behind::Length).or_else(|| film(Behind::Code))
    }

    fn found(content: &[u8], all: &[Sets], behind: Behind) -> Option<Self> {
        let before = if behind == Behind::Length { 4 } else { 0 };
        let mut orders: Vec<Vec<Option<Order>>> = all
            .iter()
            .map(|s| s.pps.iter().map(|_| None).collect())
            .collect();
        let mut pictures: Vec<Vec<Option<(Picture, Picture)>>> = all
            .iter()
            .map(|s| s.sps.iter().map(|_| None).collect())
            .collect();
        let (mut rest, mut told) = (Vec::new(), Vec::new());
        let mut units: Vec<Range<usize>> = Vec::new();
        let (mut end, mut number, mut last) = (0usize, 0u32, 0usize);
        walk(content, behind, |at, nal| {
            let payload = unescape(&nal[2..]);
            // One after another: a file may hold several films.
            let order = (last..all.len()).chain(0..last);
            let (of, (h, len, tail)) = order.into_iter().find_map(|k| {
                number += 1;
                let (o, p) = (&mut orders[k], &mut pictures[k]);
                Some((k, echo(nal, &payload, &all[k], o, p, number, behind)?))
            })?;
            last = of;
            let gap = &content[end..at - before];
            put_varint(&mut told, gap.len());
            put_varint(
                &mut told,
                usize::from(tail.odd) | usize::from(of > 0) << 1 | tail.zeros << 2,
            );
            if of > 0 {
                put_varint(&mut told, of);
            }
            rest.extend_from_slice(gap);
            rest.extend_from_slice(&nal[..2]);
            rest.extend_from_slice(&payload[..h.bytes]);
            end = at + len;
            units.push(at..end);
            Some(len)
        });
        if units.is_empty() {
            return None;
        }
        rest.extend_from_slice(&content[end..]);
        // From here on only what the reader will have.
        let sets = sets_of(&rest);
        let slices = known(&rest, &told, units.len(), &sets)?;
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
    fn range(&self, k: usize) -> Range<usize> {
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
        let mut out = START.iter().find(|s| s.0 == self.behind)?.1.to_vec();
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

/// Walk over the units of a file and hand on what may be a slice. `one` gives
/// how many bytes of the unit it took.
fn walk<'a>(file: &'a [u8], behind: Behind, mut one: impl FnMut(usize, &'a [u8]) -> Option<usize>) {
    let mut i = 0;
    match behind {
        Behind::Length => {
            while i + 8 < file.len() {
                let len = u32::from_be_bytes([file[i], file[i + 1], file[i + 2], file[i + 3]]);
                let nal = Some(len as usize)
                    .filter(|&n| n > 4 && is_slice([file[i + 4], file[i + 5]]))
                    .and_then(|n| file[i + 4..].get(..n));
                i += nal.and_then(|nal| one(i + 4, nal)).map_or(1, |n| 4 + n);
            }
        }
        Behind::Code => {
            i = stop(file, 0);
            while i + 8 < file.len() {
                let mut next = i + 1;
                if file[i + 2] == 1 && is_slice([file[i + 3], file[i + 4]]) {
                    let nal = &file[i + 3..stop(file, i + 3)];
                    if nal.len() > 4 {
                        next = i + 3 + one(i + 3, nal).unwrap_or(0);
                    }
                }
                i = stop(file, next);
            }
        }
    }
}

// --- one piece ------------------------------------------------------------------------

/// What a piece's work takes: the records of the parameter sets, the slices as
/// far as they are known, their heads, and `bodies`: their bytes or, alone,
/// what codes them. The nought in front tells it from the work of H.264.
fn job(rest: &[u8], sets: &[Sets], slices: &[Known], bodies: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0];
    put_varint(&mut out, sets.len());
    for s in sets {
        put_varint(&mut out, s.record.len());
        out.extend_from_slice(&s.record);
    }
    put_varint(&mut out, slices.len());
    let first = slices.first().map_or(0, |s| s.time);
    for s in slices {
        put_varint(&mut out, s.sets);
        put_varint(&mut out, usize::from(s.tail.odd) | s.tail.zeros << 1);
        out.extend_from_slice(&(s.time - first).to_le_bytes());
        put_varint(&mut out, s.h.bytes + 2);
        out.extend_from_slice(&rest[s.at..s.at + s.h.bytes + 2]);
    }
    for b in bodies {
        put_varint(&mut out, b.len());
        out.extend_from_slice(b);
    }
    out
}

/// A piece's work, taken from its bytes.
struct Work<'a> {
    sets: Vec<Sets>,
    slices: Vec<Known>,
    heads: Vec<&'a [u8]>,
    bodies: &'a [u8],
}

impl<'a> Work<'a> {
    fn new(b: &'a [u8]) -> Option<Self> {
        let mut b = b.strip_prefix(&[0])?;
        let count = take_varint(&mut b).filter(|n| *n <= MOST_RECORDS)?;
        let mut sets = Vec::new();
        for _ in 0..count {
            let len = take_varint(&mut b)?;
            sets.push(Sets::of(take(&mut b, len)?)?);
        }
        let count = take_varint(&mut b).filter(|n| *n <= b.len())?;
        let (mut slices, mut heads) = (Vec::with_capacity(count), Vec::with_capacity(count));
        for _ in 0..count {
            let (of, tail) = (take_varint(&mut b)?, take_varint(&mut b)?);
            let time = i64::from_le_bytes(take(&mut b, 8)?.try_into().ok()?);
            let len = take_varint(&mut b)?;
            let held = take(&mut b, len)?;
            let (h, s, p) = read_head(held, sets.get(of)?)?;
            if h.bytes + 2 != len {
                return None;
            }
            heads.push(held);
            slices.push(Known {
                turn: h.first,
                h,
                sets: of,
                s,
                p,
                at: 0,
                tail: Tail {
                    odd: tail & 1 == 1,
                    zeros: tail >> 1,
                },
                time,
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
    let mut work = Work::new(job)?;
    let (mut w, mut learned) = (Writer::new(), Learned::new());
    let bodies = &mut work.bodies;
    piece(&work.slices, &work.sets, |k, order, pictures, number| {
        let nal = take_varint(bodies)
            .and_then(|n| take(bodies, n))
            .ok_or(Bad("slices"))?;
        let payload = unescape(nal.get(2..).ok_or(Bad("slices"))?);
        let sets = &work.sets[k.sets];
        let body = payload.get(k.h.bytes..).ok_or(Bad("slices"))?;
        let flow = Take {
            from: CabacReader::new(body, start_states(k.h.start, k.h.qp)),
            to: &mut w,
            learned: &mut learned,
        };
        let by = (&sets.sps[k.s], &sets.pps[k.p], &k.h);
        follow(flow, by, order, pictures, number).map(|_| ())
    })
    .ok()?;
    Some(w.finish())
}

/// Read a piece: what [`Showing::job`] gave comes back as its slices, each
/// behind its length.
#[must_use]
pub fn read_piece(job: &[u8]) -> Option<Vec<u8>> {
    let mut work = Work::new(job)?;
    let stream = take_varint(&mut work.bodies).and_then(|n| take(&mut work.bodies, n))?;
    let (mut r, mut learned) = (Reader::new(stream), Learned::new());
    let mut out = Vec::new();
    let mut heads = work.heads.iter();
    piece(&work.slices, &work.sets, |k, order, pictures, number| {
        let head = heads.next().ok_or(Bad("slices"))?;
        let sets = &work.sets[k.sets];
        let flow = Give {
            from: &mut r,
            to: CabacWriter::new(head[2..].to_vec(), start_states(k.h.start, k.h.qp)),
            learned: &mut learned,
        };
        let by = (&sets.sps[k.s], &sets.pps[k.p], &k.h);
        let done = follow(flow, by, order, pictures, number)?;
        let from = out.len();
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&head[..2]);
        escape(&done.to.finish(), &mut out);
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

/// Whether a payload is one of [`Filming::finish`].
#[must_use]
pub fn is(payload: &[u8]) -> bool {
    START.iter().any(|s| payload.starts_with(&s.1))
}

/// A film on its way back: its pieces are read beside each other, and one is
/// all it takes to begin to play.
pub struct Showing {
    want: usize,
    behind: Behind,
    /// Where what is no slice stands in the payload.
    rest: Range<usize>,
    sets: Vec<Sets>,
    slices: Vec<Known>,
    /// The slices of every piece, and where what codes them stands.
    pieces: Vec<(Range<usize>, Range<usize>)>,
}

impl Showing {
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
                out.extend_from_slice(rest.get(at..k.at)?);
                let len = take(&mut units, 4)?;
                if self.behind == Behind::Length {
                    out.extend_from_slice(len);
                }
                let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
                out.extend_from_slice(take(&mut units, len)?);
                at = k.at + k.h.bytes + 2;
            }
            if !units.is_empty() || out.len() > self.want {
                return None;
            }
        }
        out.extend_from_slice(rest.get(at..)?);
        (out.len() == self.want).then_some(out)
    }
}
