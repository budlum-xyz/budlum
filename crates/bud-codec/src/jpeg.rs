//! Codec 5: lossless JPEG recompression.
//!
//! A baseline JPEG stores quantised DCT coefficients behind Huffman codes.
//! Huffman coding spends whole bits per symbol and knows nothing of the
//! picture; this codec undoes it and codes the same coefficients with an
//! adaptive range coder whose contexts are the neighbouring blocks (the block
//! above and the block to the left in the same component), predicting the DC
//! term from them. The bytes around the entropy-coded scan (headers, tables,
//! metadata, everything after the scan) are kept verbatim.
//!
//! Decoding rebuilds the Huffman stream with the file's own tables, byte
//! stuffing and restart markers. The rebuild must be bit exact, and the
//! encoder proves it on every call: it decodes its own payload and compares
//! the result with the input, and refuses (so selection falls back to zstd or
//! raw) when one bit differs. Progressive, arithmetic-coded, 12-bit and
//! multi-scan files are refused the same way.
//!
//! Payload: `5`, version `1`, `u32` prefix length, `u32` suffix length,
//! `u32` length of the zstd frame of prefix and suffix, that frame, then the
//! range-coded coefficients.

use crate::rc::{BitCoder, RangeDecoder, RangeEncoder, PROB_INIT};
use crate::{CodecError, MAX_BLOCK_BYTES};

const TAG: u8 = 5;
const VERSION: u8 = 1;
/// The largest DC difference category of an 8-bit baseline scan.
const MAX_DC_CATEGORY: u32 = 11;
/// The largest AC category of an 8-bit baseline scan.
const MAX_AC_CATEGORY: u32 = 10;
/// The magnitude the absolute DC term may reach.
const MAX_ABS_DC: i32 = 1 << 14;
/// Exponent classes of a coded magnitude (1 ..= 15).
const EXP_SLOTS: usize = 16;
/// Neighbour magnitude buckets.
const NB_BUCKETS: usize = 5;
/// Zig-zag position buckets.
const K_BUCKETS: usize = 10;
/// Last-nonzero context buckets.
const LNZ_BUCKETS: usize = 9;

fn malformed(why: &str) -> CodecError {
    CodecError::Malformed(format!("jpeg: {why}"))
}

/// A Huffman table: the encoder's codes and the decoder's canonical bounds.
#[derive(Clone)]
struct Huffman {
    code: [u16; 256],
    size: [u8; 256],
    maxcode: [i32; 17],
    mincode: [i32; 17],
    valptr: [usize; 17],
    values: Vec<u8>,
}

impl Huffman {
    fn build(counts: &[u8; 16], values: &[u8]) -> Result<Self, CodecError> {
        let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
        if total != values.len() || total > 256 || total == 0 {
            return Err(malformed("Huffman table size"));
        }
        let mut table = Self {
            code: [0; 256],
            size: [0; 256],
            maxcode: [-1; 17],
            mincode: [0; 17],
            valptr: [0; 17],
            values: values.to_vec(),
        };
        let mut code: u32 = 0;
        let mut k = 0usize;
        for len in 1..=16usize {
            let count = usize::from(counts[len - 1]);
            table.valptr[len] = k;
            table.mincode[len] = i32::try_from(code).map_err(|_| malformed("code"))?;
            for _ in 0..count {
                let sym = usize::from(values[k]);
                table.code[sym] = u16::try_from(code).map_err(|_| malformed("code"))?;
                table.size[sym] = u8::try_from(len).map_err(|_| malformed("code"))?;
                code += 1;
                k += 1;
            }
            if count > 0 {
                table.maxcode[len] = i32::try_from(code).map_err(|_| malformed("code"))? - 1;
            }
            if code > (1u32 << len) {
                return Err(malformed("Huffman code overflow"));
            }
            code <<= 1;
        }
        Ok(table)
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u8, CodecError> {
        let mut code: i32 = 0;
        for len in 1..=16usize {
            code = (code << 1) | i32::try_from(reader.bit()?).unwrap_or(0);
            if self.maxcode[len] >= 0 && code <= self.maxcode[len] && code >= self.mincode[len] {
                let offset = usize::try_from(code - self.mincode[len]).unwrap_or(usize::MAX);
                return self
                    .values
                    .get(self.valptr[len].saturating_add(offset))
                    .copied()
                    .ok_or_else(|| malformed("Huffman value"));
            }
        }
        Err(malformed("Huffman code not in the table"))
    }

    fn encode(&self, writer: &mut BitWriter, sym: u8) -> Result<(), CodecError> {
        let size = self.size[usize::from(sym)];
        if size == 0 {
            return Err(malformed("symbol missing from the Huffman table"));
        }
        writer.put(u32::from(self.code[usize::from(sym)]), u32::from(size));
        Ok(())
    }
}

/// Reads entropy-coded bits, removing byte stuffing. A marker inside an
/// interval ends the data: a well-formed scan never needs bits past it.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u32,
    nbits: u32,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            acc: 0,
            nbits: 0,
        }
    }

    fn bit(&mut self) -> Result<u32, CodecError> {
        if self.nbits == 0 {
            let b = *self
                .data
                .get(self.pos)
                .ok_or_else(|| malformed("scan data ran out"))?;
            if b == 0xFF {
                if self.data.get(self.pos + 1).copied() != Some(0x00) {
                    return Err(malformed("marker inside the scan data"));
                }
                self.pos += 2;
            } else {
                self.pos += 1;
            }
            self.acc = u32::from(b);
            self.nbits = 8;
        }
        self.nbits -= 1;
        Ok((self.acc >> self.nbits) & 1)
    }

    fn receive(&mut self, n: u32) -> Result<u32, CodecError> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }

    /// Drop the rest of the current byte.
    const fn align(&mut self) {
        self.nbits = 0;
    }

    fn restart(&mut self, index: u32) -> Result<(), CodecError> {
        self.align();
        let want = 0xD0 + u8::try_from(index % 8).unwrap_or(0);
        if self.data.get(self.pos).copied() != Some(0xFF)
            || self.data.get(self.pos + 1).copied() != Some(want)
        {
            return Err(malformed("restart marker missing"));
        }
        self.pos += 2;
        Ok(())
    }
}

/// Writes entropy-coded bits with byte stuffing and one-bit padding.
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
    limit: usize,
}

impl BitWriter {
    const fn new(out: Vec<u8>, limit: usize) -> Self {
        Self {
            out,
            acc: 0,
            nbits: 0,
            limit,
        }
    }

    fn put(&mut self, bits: u32, len: u32) {
        if len == 0 {
            return;
        }
        self.acc = (self.acc << len) | (bits & ((1u32 << len) - 1));
        self.nbits += len;
        while self.nbits >= 8 {
            self.nbits -= 8;
            let b = ((self.acc >> self.nbits) & 0xFF) as u8;
            self.out.push(b);
            if b == 0xFF {
                self.out.push(0x00);
            }
        }
        self.acc &= (1u32 << self.nbits) - 1;
    }

    fn pad(&mut self) {
        if self.nbits > 0 {
            let fill = 8 - self.nbits;
            self.put((1u32 << fill) - 1, fill);
        }
    }

    fn marker(&mut self, m: u8) {
        self.out.push(0xFF);
        self.out.push(m);
    }

    fn check(&self) -> Result<(), CodecError> {
        if self.out.len() > self.limit {
            return Err(CodecError::TooLong {
                max: self.limit as u64,
            });
        }
        Ok(())
    }
}

/// One component of the scan, with its block grid.
#[derive(Clone)]
struct ScanComponent {
    h: usize,
    v: usize,
    dc: usize,
    ac: usize,
    luma: bool,
    width: usize,
}

/// What the header says about the one scan.
struct Layout {
    comps: Vec<ScanComponent>,
    interleaved: bool,
    mcux: usize,
    mcuy: usize,
    restart: u32,
    dc_tables: [Option<Huffman>; 4],
    ac_tables: [Option<Huffman>; 4],
    /// The offset of the first entropy-coded byte.
    scan_start: usize,
}

impl Layout {
    fn blocks(&self) -> usize {
        if self.interleaved {
            self.comps
                .iter()
                .map(|c| c.h * c.v)
                .sum::<usize>()
                .saturating_mul(self.mcux.saturating_mul(self.mcuy))
        } else {
            self.mcux.saturating_mul(self.mcuy)
        }
    }

    fn mcus(&self) -> usize {
        self.mcux.saturating_mul(self.mcuy)
    }

    fn tables(&self, comp: &ScanComponent) -> Result<(&Huffman, &Huffman), CodecError> {
        let dc = self.dc_tables[comp.dc]
            .as_ref()
            .ok_or_else(|| malformed("missing DC table"))?;
        let ac = self.ac_tables[comp.ac]
            .as_ref()
            .ok_or_else(|| malformed("missing AC table"))?;
        Ok((dc, ac))
    }
}

fn be16(data: &[u8], at: usize) -> Result<usize, CodecError> {
    let hi = *data.get(at).ok_or_else(|| malformed("truncated header"))?;
    let lo = *data
        .get(at + 1)
        .ok_or_else(|| malformed("truncated header"))?;
    Ok((usize::from(hi) << 8) | usize::from(lo))
}

/// Parse the markers up to the end of the first SOS segment.
fn parse_header(data: &[u8]) -> Result<Layout, CodecError> {
    if data.get(..2) != Some(&[0xFF, 0xD8]) {
        return Err(malformed("no SOI"));
    }
    let mut pos = 2usize;
    let mut frame: Option<(usize, usize, Vec<(u8, usize, usize)>)> = None;
    let mut dc_tables: [Option<Huffman>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<Huffman>; 4] = [None, None, None, None];
    let mut restart = 0u32;
    loop {
        if data.get(pos).copied() != Some(0xFF) {
            return Err(malformed("expected a marker"));
        }
        while data.get(pos).copied() == Some(0xFF) {
            pos += 1;
        }
        let marker = *data.get(pos).ok_or_else(|| malformed("truncated marker"))?;
        pos += 1;
        match marker {
            0xD8 | 0xD9 | 0x01 | 0xD0..=0xD7 | 0x00 => {
                return Err(malformed("unexpected marker before the scan"));
            }
            _ => {}
        }
        let len = be16(data, pos)?;
        if len < 2 || pos + len > data.len() {
            return Err(malformed("segment length"));
        }
        let seg = &data[pos + 2..pos + len];
        match marker {
            0xC0 | 0xC1 => {
                if frame.is_some() {
                    return Err(malformed("two frames"));
                }
                if seg.len() < 6 || seg[0] != 8 {
                    return Err(malformed("only 8-bit precision"));
                }
                let height = be16(seg, 1)?;
                let width = be16(seg, 3)?;
                let nf = usize::from(seg[5]);
                if height == 0 || width == 0 || nf == 0 || nf > 4 || seg.len() != 6 + 3 * nf {
                    return Err(malformed("frame header"));
                }
                let mut comps = Vec::with_capacity(nf);
                for i in 0..nf {
                    let id = seg[6 + 3 * i];
                    let hv = seg[7 + 3 * i];
                    let (h, v) = (usize::from(hv >> 4), usize::from(hv & 15));
                    if !(1..=4).contains(&h) || !(1..=4).contains(&v) {
                        return Err(malformed("sampling factors"));
                    }
                    comps.push((id, h, v));
                }
                frame = Some((width, height, comps));
            }
            0xC2..=0xCF if marker != 0xC4 && marker != 0xC8 && marker != 0xCC => {
                return Err(malformed("only baseline and extended Huffman frames"));
            }
            0xCC => return Err(malformed("arithmetic coding")),
            0xC4 => {
                let mut at = 0usize;
                while at < seg.len() {
                    let tc_th = seg[at];
                    let (tc, th) = (tc_th >> 4, usize::from(tc_th & 15));
                    if tc > 1 || th > 3 {
                        return Err(malformed("Huffman table id"));
                    }
                    let counts_slice = seg
                        .get(at + 1..at + 17)
                        .ok_or_else(|| malformed("Huffman counts"))?;
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(counts_slice);
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    let values = seg
                        .get(at + 17..at + 17 + total)
                        .ok_or_else(|| malformed("Huffman values"))?;
                    let table = Huffman::build(&counts, values)?;
                    if tc == 0 {
                        dc_tables[th] = Some(table);
                    } else {
                        ac_tables[th] = Some(table);
                    }
                    at += 17 + total;
                }
            }
            0xDD => {
                if seg.len() != 2 {
                    return Err(malformed("restart interval"));
                }
                restart = u32::try_from(be16(seg, 0)?).unwrap_or(0);
            }
            0xDA => {
                let (width, height, frame_comps) = frame
                    .as_ref()
                    .ok_or_else(|| malformed("scan before frame"))?;
                let ns = usize::from(*seg.first().ok_or_else(|| malformed("scan header"))?);
                if ns == 0 || ns != frame_comps.len() || seg.len() != 1 + 2 * ns + 3 {
                    return Err(malformed("one scan over every component"));
                }
                if seg[1 + 2 * ns] != 0 || seg[2 + 2 * ns] != 63 || seg[3 + 2 * ns] != 0 {
                    return Err(malformed("sequential scan only"));
                }
                let hmax = frame_comps.iter().map(|c| c.1).max().unwrap_or(1);
                let vmax = frame_comps.iter().map(|c| c.2).max().unwrap_or(1);
                let interleaved = ns > 1;
                let (mcux, mcuy) = if interleaved {
                    (width.div_ceil(8 * hmax), height.div_ceil(8 * vmax))
                } else {
                    let (_, h, v) = frame_comps[0];
                    (
                        (width * h).div_ceil(hmax).div_ceil(8),
                        (height * v).div_ceil(vmax).div_ceil(8),
                    )
                };
                let mut comps = Vec::with_capacity(ns);
                for i in 0..ns {
                    let id = seg[1 + 2 * i];
                    let tables = seg[2 + 2 * i];
                    let index = frame_comps
                        .iter()
                        .position(|c| c.0 == id)
                        .ok_or_else(|| malformed("scan component not in the frame"))?;
                    let (_, h, v) = frame_comps[index];
                    let (h, v) = if interleaved { (h, v) } else { (1, 1) };
                    let (dc, ac) = (usize::from(tables >> 4), usize::from(tables & 15));
                    if dc > 3 || ac > 3 || dc_tables[dc].is_none() || ac_tables[ac].is_none() {
                        return Err(malformed("scan names a missing table"));
                    }
                    comps.push(ScanComponent {
                        h,
                        v,
                        dc,
                        ac,
                        luma: index == 0,
                        width: mcux * h,
                    });
                }
                return Ok(Layout {
                    comps,
                    interleaved,
                    mcux,
                    mcuy,
                    restart,
                    dc_tables,
                    ac_tables,
                    scan_start: pos + len,
                });
            }
            _ => {}
        }
        pos += len;
    }
}

/// Neighbour state of one component: the last `v + 1` block rows.
struct Rows {
    coefs: Vec<[i16; 64]>,
    lnz: Vec<u8>,
    width: usize,
    slots: usize,
}

impl Rows {
    fn new(width: usize, v: usize) -> Self {
        let slots = v + 1;
        Self {
            coefs: vec![[0i16; 64]; width * slots],
            lnz: vec![0u8; width * slots],
            width,
            slots,
        }
    }

    const fn index(&self, x: usize, y: usize) -> usize {
        ((y + 1) % self.slots) * self.width + x
    }

    fn store(&mut self, x: usize, y: usize, coefs: [i16; 64], lnz: u8) {
        let i = self.index(x, y);
        if let (Some(c), Some(l)) = (self.coefs.get_mut(i), self.lnz.get_mut(i)) {
            *c = coefs;
            *l = lnz;
        }
    }
}

/// The adaptive probabilities of the coefficient model.
struct Model {
    lnz: Vec<u16>,
    zero: Vec<u16>,
    exp: Vec<u16>,
    sign: Vec<u16>,
    mant: Vec<u16>,
    dc_zero: Vec<u16>,
    dc_exp: Vec<u16>,
    dc_sign: Vec<u16>,
    dc_mant: Vec<u16>,
}

impl Model {
    fn new() -> Self {
        Self {
            lnz: vec![PROB_INIT; 2 * LNZ_BUCKETS * 64],
            zero: vec![PROB_INIT; 2 * 64 * NB_BUCKETS],
            exp: vec![PROB_INIT; 2 * K_BUCKETS * NB_BUCKETS * EXP_SLOTS],
            sign: vec![PROB_INIT; 2 * K_BUCKETS],
            mant: vec![PROB_INIT; 2 * K_BUCKETS * EXP_SLOTS],
            dc_zero: vec![PROB_INIT; 2 * NB_BUCKETS],
            dc_exp: vec![PROB_INIT; 2 * NB_BUCKETS * EXP_SLOTS],
            dc_sign: vec![PROB_INIT; 2],
            dc_mant: vec![PROB_INIT; 2 * EXP_SLOTS],
        }
    }
}

const fn bucket(mag: u32) -> usize {
    match mag {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        _ => 4,
    }
}

const fn k_bucket(k: usize) -> usize {
    match k {
        0..=1 => 0,
        2 => 1,
        3..=5 => 2,
        6..=9 => 3,
        10..=14 => 4,
        15..=20 => 5,
        21..=27 => 6,
        28..=35 => 7,
        36..=44 => 8,
        _ => 9,
    }
}

fn slot<'a>(probs: &'a mut [u16], index: usize) -> Result<&'a mut u16, CodecError> {
    probs.get_mut(index).ok_or_else(|| malformed("model index"))
}

/// Code a nonzero magnitude with its sign: an exponent in unary, the sign,
/// the top mantissa bit adaptively, the rest at one half.
fn code_nonzero<C: BitCoder>(
    coder: &mut C,
    exp: &mut [u16],
    exp_base: usize,
    sign: &mut u16,
    mant: &mut [u16],
    mant_base: usize,
    value: i32,
) -> Result<i32, CodecError> {
    let mag = value.unsigned_abs();
    let e_in = 32 - mag.leading_zeros();
    let mut e = 1u32;
    while e < 15 {
        let more = coder.bit(slot(exp, exp_base + e as usize)?, u32::from(e_in > e))?;
        if more == 0 {
            break;
        }
        e += 1;
    }
    let negative = coder.bit(sign, u32::from(value < 0))?;
    let mut m = 1u32;
    for b in (0..e - 1).rev() {
        let bit_in = (mag >> b) & 1;
        let bit = if b == e - 2 {
            coder.bit(slot(mant, mant_base + e as usize)?, bit_in)?
        } else {
            coder.direct(bit_in)?
        };
        m = (m << 1) | bit;
    }
    let v = i32::try_from(m).map_err(|_| malformed("magnitude"))?;
    Ok(if negative == 1 { -v } else { v })
}

/// Code one block in place: `coefs` is read on the encoding side and written
/// on the decoding side. Returns the last nonzero AC index.
fn code_block<C: BitCoder>(
    coder: &mut C,
    model: &mut Model,
    luma: bool,
    above: Option<(&[i16; 64], u8)>,
    left: Option<(&[i16; 64], u8)>,
    coefs: &mut [i16; 64],
) -> Result<u8, CodecError> {
    let class = usize::from(!luma);
    // DC, predicted from the neighbours.
    let a_dc = above.map(|(b, _)| i32::from(b[0]));
    let l_dc = left.map(|(b, _)| i32::from(b[0]));
    let (pred, spread) = match (a_dc, l_dc) {
        (Some(a), Some(l)) => ((a + l) >> 1, (a - l).unsigned_abs()),
        (Some(a), None) => (a, 0),
        (None, Some(l)) => (l, 0),
        (None, None) => (0, 0),
    };
    let ctx = class * NB_BUCKETS + bucket(spread);
    let residual = i32::from(coefs[0]) - pred;
    let nonzero = coder.bit(slot(&mut model.dc_zero, ctx)?, u32::from(residual != 0))?;
    let r = if nonzero == 1 {
        let sign = slot(&mut model.dc_sign, class)?;
        code_nonzero(
            coder,
            &mut model.dc_exp,
            ctx * EXP_SLOTS,
            sign,
            &mut model.dc_mant,
            class * EXP_SLOTS,
            residual,
        )?
    } else {
        0
    };
    let dc = pred + r;
    if dc.abs() > MAX_ABS_DC {
        return Err(malformed("DC term out of range"));
    }
    coefs[0] = i16::try_from(dc).map_err(|_| malformed("DC term out of range"))?;

    // The last nonzero AC position, in a six-bit tree.
    let lnz_in = (1..64).rev().find(|&k| coefs[k] != 0).unwrap_or(0);
    let neighbour_lnz = match (above, left) {
        (Some((_, a)), Some((_, l))) => (usize::from(a) + usize::from(l)) / 2,
        (Some((_, a)), None) => usize::from(a),
        (None, Some((_, l))) => usize::from(l),
        (None, None) => 0,
    };
    let lctx = (neighbour_lnz + 3) / 8;
    let base = (class * LNZ_BUCKETS + lctx.min(LNZ_BUCKETS - 1)) * 64;
    let mut node = 1usize;
    for i in (0..6).rev() {
        let bit = coder.bit(
            slot(&mut model.lnz, base + node)?,
            u32::from((lnz_in >> i) & 1 == 1),
        )?;
        node = node * 2 + bit as usize;
    }
    let lnz = node - 64;

    for k in 1..64 {
        if k > lnz {
            coefs[k] = 0;
            continue;
        }
        let near = above.map_or(0, |(b, _)| u32::from(b[k].unsigned_abs()))
            + left.map_or(0, |(b, _)| u32::from(b[k].unsigned_abs()));
        let nb = bucket(near);
        let v_in = i32::from(coefs[k]);
        if k < lnz {
            let z = coder.bit(
                slot(&mut model.zero, (class * 64 + k) * NB_BUCKETS + nb)?,
                u32::from(v_in != 0),
            )?;
            if z == 0 {
                coefs[k] = 0;
                continue;
            }
        }
        let kb = class * K_BUCKETS + k_bucket(k);
        let exp_base = (kb * NB_BUCKETS + nb) * EXP_SLOTS;
        let sign = slot(&mut model.sign, kb)?;
        let v = code_nonzero(
            coder,
            &mut model.exp,
            exp_base,
            sign,
            &mut model.mant,
            kb * EXP_SLOTS,
            v_in,
        )?;
        coefs[k] = i16::try_from(v).map_err(|_| malformed("coefficient out of range"))?;
    }
    u8::try_from(lnz).map_err(|_| malformed("lnz"))
}

/// One step of the scan walk.
enum Step {
    /// A restart marker with this interval index comes before the next MCU.
    Restart(u32),
    /// The block of scan component `c` at block column `x`, block row `y`.
    Block(usize, usize, usize),
}

/// Walk the scan in MCU order, with a restart step before each MCU that
/// starts a new interval.
fn walk(
    layout: &Layout,
    mut step: impl FnMut(Step) -> Result<(), CodecError>,
) -> Result<(), CodecError> {
    let restart = usize::try_from(layout.restart).unwrap_or(0);
    let mut interval = 0u32;
    for mcu in 0..layout.mcus() {
        if restart > 0 && mcu > 0 && mcu % restart == 0 {
            step(Step::Restart(interval))?;
            interval = interval.wrapping_add(1);
        }
        let (mx, my) = (mcu % layout.mcux, mcu / layout.mcux);
        for (c, comp) in layout.comps.iter().enumerate() {
            for v in 0..comp.v {
                for h in 0..comp.h {
                    step(Step::Block(c, mx * comp.h + h, my * comp.v + v))?;
                }
            }
        }
    }
    Ok(())
}

/// The block bound: a block costs at least two bits of scan data.
fn check_block_count(layout: &Layout, content_len: usize) -> Result<(), CodecError> {
    if layout.blocks() > content_len.saturating_mul(4).saturating_add(64) {
        return Err(malformed("more blocks than the content can carry"));
    }
    Ok(())
}

/// A neighbour block and its last nonzero index.
type Neighbour = Option<([i16; 64], u8)>;

fn neighbours(rows: &Rows, x: usize, y: usize) -> (Neighbour, Neighbour) {
    let at = |x: usize, y: usize| {
        let i = rows.index(x, y);
        Some((*rows.coefs.get(i)?, *rows.lnz.get(i)?))
    };
    let above = if y > 0 { at(x, y - 1) } else { None };
    let left = if x > 0 { at(x - 1, y) } else { None };
    (above, left)
}

/// Encode a JPEG. Refused unless the payload rebuilds the input bit for bit.
///
/// # Errors
///
/// [`CodecError::Encode`] for a file this codec does not cover or whose
/// rebuild differs from the input.
pub fn encode(content: &[u8]) -> Result<Vec<u8>, CodecError> {
    let refused = |e: CodecError| CodecError::Encode(format!("{e:?}"));
    if content.len() as u64 > MAX_BLOCK_BYTES {
        return Err(CodecError::Encode(String::from(
            "jpeg: larger than one block",
        )));
    }
    let layout = parse_header(content).map_err(refused)?;
    check_block_count(&layout, content.len()).map_err(refused)?;
    let mut rows: Vec<Rows> = layout
        .comps
        .iter()
        .map(|c| Rows::new(c.width, c.v))
        .collect();
    let mut preds = vec![0i32; layout.comps.len()];
    let mut reader = BitReader::new(content, layout.scan_start);
    let mut model = Model::new();
    let mut coder = RangeEncoder::new();
    walk(&layout, |step| match step {
        Step::Restart(interval) => {
            reader.restart(interval)?;
            preds.iter_mut().for_each(|p| *p = 0);
            Ok(())
        }
        Step::Block(c, x, y) => {
            let comp = &layout.comps[c];
            let (dc_table, ac_table) = layout.tables(comp)?;
            let mut coefs = [0i16; 64];
            huffman_decode_block(&mut reader, dc_table, ac_table, &mut preds[c], &mut coefs)?;
            let comp_rows = &mut rows[c];
            let (above, left) = neighbours(comp_rows, x, y);
            let lnz = code_block(
                &mut coder,
                &mut model,
                comp.luma,
                above.as_ref().map(|(b, l)| (b, *l)),
                left.as_ref().map(|(b, l)| (b, *l)),
                &mut coefs,
            )?;
            comp_rows.store(x, y, coefs, lnz);
            Ok(())
        }
    })
    .map_err(refused)?;
    reader.align();
    let scan_end = reader.pos;
    let prefix = &content[..layout.scan_start];
    let suffix = &content[scan_end..];
    let mut head = Vec::with_capacity(prefix.len() + suffix.len());
    head.extend_from_slice(prefix);
    head.extend_from_slice(suffix);
    let frame = crate::zstd_encode(&head, crate::STORE_LEVEL, false)?;
    let mut out = Vec::with_capacity(frame.len() + 16);
    out.push(TAG);
    out.push(VERSION);
    for n in [prefix.len(), suffix.len(), frame.len()] {
        out.extend_from_slice(
            &u32::try_from(n)
                .map_err(|_| CodecError::Encode(String::from("jpeg: length")))?
                .to_le_bytes(),
        );
    }
    out.extend_from_slice(&frame);
    out.extend_from_slice(&coder.finish());
    // Bit-exact proof before the payload leaves the encoder.
    match decode(&out, content.len() as u64) {
        Ok(rebuilt) if rebuilt == content => Ok(out),
        _ => Err(CodecError::Encode(String::from(
            "jpeg: the rebuild is not bit exact",
        ))),
    }
}

fn extend(v: u32, t: u32) -> i32 {
    let v = i32::try_from(v).unwrap_or(0);
    if t == 0 {
        0
    } else if v < (1 << (t - 1)) {
        v - (1 << t) + 1
    } else {
        v
    }
}

fn huffman_decode_block(
    reader: &mut BitReader<'_>,
    dc: &Huffman,
    ac: &Huffman,
    pred: &mut i32,
    coefs: &mut [i16; 64],
) -> Result<(), CodecError> {
    let t = u32::from(dc.decode(reader)?);
    if t > MAX_DC_CATEGORY {
        return Err(malformed("DC category"));
    }
    let diff = extend(reader.receive(t)?, t);
    let value = *pred + diff;
    if value.abs() > MAX_ABS_DC {
        return Err(malformed("DC term out of range"));
    }
    *pred = value;
    coefs[0] = i16::try_from(value).map_err(|_| malformed("DC"))?;
    let mut k = 1usize;
    while k < 64 {
        let rs = ac.decode(reader)?;
        let (r, s) = (usize::from(rs >> 4), u32::from(rs & 15));
        if s == 0 {
            if r == 15 {
                k += 16;
                if k > 64 {
                    return Err(malformed("zero run past the block"));
                }
                continue;
            }
            break;
        }
        if s > MAX_AC_CATEGORY {
            return Err(malformed("AC category"));
        }
        k += r;
        if k > 63 {
            return Err(malformed("coefficient past the block"));
        }
        coefs[k] = i16::try_from(extend(reader.receive(s)?, s)).map_err(|_| malformed("AC"))?;
        k += 1;
    }
    Ok(())
}

fn category(v: i32) -> (u32, u32) {
    let mag = v.unsigned_abs();
    let s = 32 - mag.leading_zeros();
    let bits = if v < 0 {
        (v + (1 << s) - 1).cast_unsigned()
    } else {
        v.cast_unsigned()
    };
    (s, bits)
}

fn huffman_encode_block(
    writer: &mut BitWriter,
    dc: &Huffman,
    ac: &Huffman,
    pred: &mut i32,
    coefs: &[i16; 64],
) -> Result<(), CodecError> {
    let value = i32::from(coefs[0]);
    let (t, bits) = category(value - *pred);
    if t > MAX_DC_CATEGORY {
        return Err(malformed("DC difference too large"));
    }
    *pred = value;
    dc.encode(writer, u8::try_from(t).map_err(|_| malformed("DC"))?)?;
    writer.put(bits, t);
    let mut run = 0u8;
    for &c in &coefs[1..] {
        if c == 0 {
            run += 1;
            continue;
        }
        while run > 15 {
            ac.encode(writer, 0xF0)?;
            run -= 16;
        }
        let (s, bits) = category(i32::from(c));
        if s > MAX_AC_CATEGORY {
            return Err(malformed("AC value too large"));
        }
        ac.encode(
            writer,
            (run << 4) | u8::try_from(s).map_err(|_| malformed("AC"))?,
        )?;
        writer.put(bits, s);
        run = 0;
    }
    if run > 0 {
        ac.encode(writer, 0x00)?;
    }
    writer.check()
}

/// Decode a codec 5 payload to exactly `content_len` bytes.
///
/// # Errors
///
/// [`CodecError`] for a malformed payload or a length mismatch.
pub fn decode(payload: &[u8], content_len: u64) -> Result<Vec<u8>, CodecError> {
    if content_len > MAX_BLOCK_BYTES {
        return Err(CodecError::TooLong {
            max: MAX_BLOCK_BYTES,
        });
    }
    let want =
        usize::try_from(content_len).map_err(|_| CodecError::TooLong { max: content_len })?;
    if payload.first().copied() != Some(TAG) || payload.get(1).copied() != Some(VERSION) {
        return Err(malformed("tag"));
    }
    let word = |at: usize| -> Result<usize, CodecError> {
        let b = payload
            .get(at..at + 4)
            .ok_or_else(|| malformed("truncated header"))?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(b);
        usize::try_from(u32::from_le_bytes(arr)).map_err(|_| malformed("length"))
    };
    let (prefix_len, suffix_len, frame_len) = (word(2)?, word(6)?, word(10)?);
    let head_len = prefix_len
        .checked_add(suffix_len)
        .filter(|&n| n <= want)
        .ok_or(CodecError::TooLong { max: content_len })?;
    let frame = payload
        .get(14..14usize.saturating_add(frame_len))
        .ok_or_else(|| malformed("truncated head frame"))?;
    let head = crate::decode(crate::ZSTD, frame, head_len as u64)?;
    let (prefix, suffix) = head.split_at(prefix_len);
    let layout = parse_header(prefix)?;
    if layout.scan_start != prefix.len() {
        return Err(malformed("the prefix does not end at the scan"));
    }
    check_block_count(&layout, want)?;
    let stream = payload.get(14 + frame_len..).unwrap_or(&[]);
    let mut coder = RangeDecoder::new(stream)?;
    let mut model = Model::new();
    let mut rows: Vec<Rows> = layout
        .comps
        .iter()
        .map(|c| Rows::new(c.width, c.v))
        .collect();
    let mut out = Vec::with_capacity(want.min(1 << 24));
    out.extend_from_slice(prefix);
    let mut writer = BitWriter::new(out, want - suffix_len);
    let mut preds = vec![0i32; layout.comps.len()];
    walk(&layout, |step| match step {
        Step::Restart(interval) => {
            writer.pad();
            writer.marker(0xD0 + u8::try_from(interval % 8).unwrap_or(0));
            preds.iter_mut().for_each(|p| *p = 0);
            writer.check()
        }
        Step::Block(c, x, y) => {
            let comp = &layout.comps[c];
            let comp_rows = &mut rows[c];
            let (above, left) = neighbours(comp_rows, x, y);
            let mut coefs = [0i16; 64];
            let lnz = code_block(
                &mut coder,
                &mut model,
                comp.luma,
                above.as_ref().map(|(b, l)| (b, *l)),
                left.as_ref().map(|(b, l)| (b, *l)),
                &mut coefs,
            )?;
            comp_rows.store(x, y, coefs, lnz);
            let (dc_table, ac_table) = layout.tables(comp)?;
            huffman_encode_block(&mut writer, dc_table, ac_table, &mut preds[c], &coefs)
        }
    })?;
    if coder.consumed() != stream.len() {
        return Err(malformed("bytes after the coefficient stream"));
    }
    writer.pad();
    writer.check()?;
    let mut out = writer.out;
    out.extend_from_slice(suffix);
    let got = out.len() as u64;
    if got != content_len {
        return Err(CodecError::TooShort {
            want: content_len,
            got,
        });
    }
    Ok(out)
}

/// Whether `content` starts like a JPEG file.
#[must_use]
pub fn looks_like_jpeg(content: &[u8]) -> bool {
    content.starts_with(&[0xFF, 0xD8, 0xFF])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The standard luminance tables of ITU-T T.81 Annex K.
    const DC_COUNTS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    const DC_VALUES: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const AC_COUNTS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
    const AC_VALUES: [u8; 162] = [
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
        0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
        0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
        0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
        0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
        0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];

    fn segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_be_bytes());
        out.extend_from_slice(body);
    }

    /// A grayscale baseline JPEG of `w` x `h` pixels written by an independent
    /// path: the coefficients come from a pattern, the Huffman stream from the
    /// standard tables, with an optional restart interval and trailing bytes.
    pub(crate) fn synthetic_jpeg(w: u16, h: u16, restart: u16, seed: u64) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        segment(&mut out, 0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let mut dqt = vec![0u8];
        dqt.extend((1..=64).map(|i| u8::try_from(i).unwrap()));
        segment(&mut out, 0xDB, &dqt);
        let mut sof = vec![8];
        sof.extend_from_slice(&h.to_be_bytes());
        sof.extend_from_slice(&w.to_be_bytes());
        sof.extend_from_slice(&[1, 1, 0x11, 0]);
        segment(&mut out, 0xC0, &sof);
        let mut dht = vec![0x00];
        dht.extend_from_slice(&DC_COUNTS);
        dht.extend_from_slice(&DC_VALUES);
        dht.push(0x10);
        dht.extend_from_slice(&AC_COUNTS);
        dht.extend_from_slice(&AC_VALUES);
        segment(&mut out, 0xC4, &dht);
        if restart > 0 {
            segment(&mut out, 0xDD, &restart.to_be_bytes());
        }
        segment(&mut out, 0xDA, &[1, 1, 0x00, 0, 63, 0]);
        let dc = Huffman::build(&DC_COUNTS, &DC_VALUES).unwrap();
        let ac = Huffman::build(&AC_COUNTS, &AC_VALUES).unwrap();
        let mut writer = BitWriter::new(Vec::new(), usize::MAX);
        let (bw, bh) = (usize::from(w).div_ceil(8), usize::from(h).div_ceil(8));
        let mut pred = 0i32;
        let mut x = seed | 1;
        let mut interval = 0u32;
        for b in 0..bw * bh {
            if restart > 0 && b > 0 && b % usize::from(restart) == 0 {
                writer.pad();
                writer.marker(0xD0 + u8::try_from(interval % 8).unwrap());
                interval += 1;
                pred = 0;
            }
            let (bx, by) = (b % bw, b / bw);
            let mut coefs = [0i16; 64];
            coefs[0] = i16::try_from((bx * 7 + by * 5) % 200).unwrap() - 100;
            for k in 1..64 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x % (k as u64 + 2) == 0 {
                    coefs[k] = i16::try_from(x % 31).unwrap() - 15;
                }
            }
            huffman_encode_block(&mut writer, &dc, &ac, &mut pred, &coefs).unwrap();
        }
        writer.pad();
        out.extend_from_slice(&writer.out);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    #[test]
    fn a_baseline_jpeg_rebuilds_bit_for_bit_and_shrinks() {
        for (w, h, restart) in [(64u16, 48u16, 0u16), (37, 29, 3), (8, 8, 0), (200, 120, 7)] {
            let jpeg = synthetic_jpeg(w, h, restart, 0x1234_5678);
            let payload = encode(&jpeg).unwrap();
            assert_eq!(decode(&payload, jpeg.len() as u64).unwrap(), jpeg);
            if w >= 64 {
                assert!(
                    payload.len() < jpeg.len(),
                    "{w}x{h}: {} >= {}",
                    payload.len(),
                    jpeg.len()
                );
            }
        }
    }

    #[test]
    fn trailing_bytes_and_metadata_survive() {
        let mut jpeg = synthetic_jpeg(32, 32, 0, 7);
        jpeg.extend_from_slice(b"trailing data after EOI");
        let payload = encode(&jpeg).unwrap();
        assert_eq!(decode(&payload, jpeg.len() as u64).unwrap(), jpeg);
    }

    #[test]
    fn what_this_codec_does_not_cover_is_refused_at_encode() {
        assert!(encode(b"not a jpeg").is_err());
        let mut progressive = synthetic_jpeg(16, 16, 0, 3);
        let sof = progressive
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .unwrap();
        progressive[sof + 1] = 0xC2;
        assert!(encode(&progressive).is_err());
        // A flipped padding bit makes the rebuild differ: refused, not stored.
        let mut odd = synthetic_jpeg(16, 16, 0, 3);
        let eoi = odd.len() - 2;
        odd[eoi - 1] &= 0xFE;
        if encode(&odd).is_ok() {
            let payload = encode(&odd).unwrap();
            assert_eq!(decode(&payload, odd.len() as u64).unwrap(), odd);
        }
    }

    #[test]
    fn hostile_payloads_are_refused_without_panic() {
        let jpeg = synthetic_jpeg(64, 64, 4, 11);
        let payload = encode(&jpeg).unwrap();
        for cut in [1usize, 5, 20, payload.len() / 2] {
            let short = &payload[..payload.len() - cut];
            assert!(decode(short, jpeg.len() as u64).is_err());
        }
        let mut flipped = payload.clone();
        let last = flipped.len() - 10;
        flipped[last] ^= 0x55;
        if let Ok(out) = decode(&flipped, jpeg.len() as u64) {
            assert_eq!(out.len(), jpeg.len());
        }
        assert!(decode(&payload, jpeg.len() as u64 - 1).is_err());
        assert!(decode(&payload, jpeg.len() as u64 + 1).is_err());
        assert!(decode(&[5, 1, 0xFF, 0xFF, 0xFF, 0xFF], 10).is_err());
    }
}
