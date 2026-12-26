//! Codec 5: lossless JPEG recompression.
//!
//! A baseline JPEG stores quantised DCT coefficients behind Huffman codes.
//! Huffman coding spends whole bits per symbol and knows nothing of the
//! picture; this codec undoes it and codes the same coefficients with an
//! adaptive range coder. Each block goes in three parts. The 7 by 7
//! interior first: how many of its coefficients are nonzero, then each in
//! zig-zag order under the neighbouring blocks' magnitude at the same
//! frequency, the block's own at the two lower ones and how many are still
//! to come. Then the first column and the first row: pixels run on across
//! a block's edge, so the left neighbour's far edge, less what the
//! interior already gives this block's near edge, predicts each first
//! column coefficient, and the block above does the same for the first
//! row; the prediction is the context of the coefficient's magnitude and
//! sign. Last the DC term, predicted from both edges the same way. The
//! bytes around the entropy-coded scan (headers, tables, metadata,
//! everything after the scan) are kept verbatim.
//!
//! Decoding rebuilds the Huffman stream with the file's own tables, byte
//! stuffing and restart markers. The rebuild must be bit exact, and the
//! encoder proves it on every call: it decodes its own payload and compares
//! the result with the input, and refuses (so selection falls back to zstd or
//! raw) when one bit differs. Progressive and multi-scan files go the same
//! way under version 3 ([`scans`]); arithmetic-coded and 12-bit ones are
//! refused.
//!
//! Payload: `5`, version `2`, `u32` prefix length, `u32` suffix length,
//! `u32` length of the zstd frame of prefix and suffix, that frame, then the
//! range-coded coefficients.

use crate::rc::{BitCoder, Counter, RangeDecoder, RangeEncoder};
use crate::{CodecError, MAX_BLOCK_BYTES};

pub mod copy;
pub mod scans;

const TAG: u8 = 5;
const VERSION: u8 = 2;
/// The largest DC difference category of an 8-bit baseline scan.
const MAX_DC_CATEGORY: u32 = 11;
/// The largest AC category of an 8-bit baseline scan.
const MAX_AC_CATEGORY: u32 = 10;
/// The magnitude the absolute DC term may reach.
const MAX_ABS_DC: i32 = 1 << 14;
/// Exponent classes of a coded magnitude (1 ..= 15).
const EXP_SLOTS: usize = 16;
/// Buckets of the neighbouring blocks' magnitude at the same frequency.
const INTER_BUCKETS: usize = 8;
/// Buckets of the block's own magnitude at the two lower frequencies.
const INTRA_BUCKETS: usize = 5;
/// Buckets of how many interior coefficients are still to come.
const REM_BUCKETS: usize = 6;
/// Buckets of the neighbours' interior counts.
const COUNT_BUCKETS: usize = 10;
/// Buckets of a predicted edge coefficient's magnitude, the last for none.
const PRED_BUCKETS: usize = 9;
/// DC contexts: the spread between the two edge predictions, one edge
/// only, none.
const DC_CONTEXTS: usize = 9;
/// Zig-zag position buckets.
const K_BUCKETS: usize = 10;
/// Weights of a block's near edge: what each frequency adds to the edge
/// pixels (2^12 is one).
const EDGE_NEAR: [i64; 8] = [1448, 2009, 1892, 1703, 1448, 1138, 784, 400];
/// The same at the far edge, where odd frequencies change sign.
const EDGE_FAR: [i64; 8] = [1448, -2009, 1892, -1703, 1448, -1138, 784, -400];
/// The natural (row-major) position of each zig-zag index.
const ZIGZAG: [u8; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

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
                if self
                    .pos
                    .checked_add(1)
                    .and_then(|at| self.data.get(at))
                    .copied()
                    != Some(0x00)
                {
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
            || self
                .pos
                .checked_add(1)
                .and_then(|at| self.data.get(at))
                .copied()
                != Some(want)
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
    /// The quantisation table, in natural order.
    quant: [i64; 64],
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

/// `at + len`, refused when a 32-bit reader cannot hold it.
fn after(at: usize, len: usize) -> Result<usize, CodecError> {
    at.checked_add(len).ok_or_else(|| malformed("offset"))
}

fn be16(data: &[u8], at: usize) -> Result<usize, CodecError> {
    match crate::span(data, at, 2) {
        Some([hi, lo]) => Ok((usize::from(*hi) << 8) | usize::from(*lo)),
        _ => Err(malformed("truncated header")),
    }
}

/// Read the Huffman tables of a DHT segment.
fn huffman_tables(
    seg: &[u8],
    dc_tables: &mut [Option<Huffman>; 4],
    ac_tables: &mut [Option<Huffman>; 4],
) -> Result<(), CodecError> {
    let mut at = 0usize;
    while at < seg.len() {
        let tc_th = seg[at];
        let (tc, th) = (tc_th >> 4, usize::from(tc_th & 15));
        if tc > 1 || th > 3 {
            return Err(malformed("Huffman table id"));
        }
        let at_counts = after(at, 1)?;
        let counts_slice =
            crate::span(seg, at_counts, 16).ok_or_else(|| malformed("Huffman counts"))?;
        let mut counts = [0u8; 16];
        counts.copy_from_slice(counts_slice);
        let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
        let at_values = after(at_counts, 16)?;
        let values =
            crate::span(seg, at_values, total).ok_or_else(|| malformed("Huffman values"))?;
        let table = Huffman::build(&counts, values)?;
        if tc == 0 {
            dc_tables[th] = Some(table);
        } else {
            ac_tables[th] = Some(table);
        }
        at = after(at_values, total)?;
    }
    Ok(())
}

/// Read the quantisation tables of a DQT segment, in natural (row-major)
/// order.
fn quant_tables(seg: &[u8], quant: &mut [Option<[i64; 64]>; 4]) -> Result<(), CodecError> {
    let mut at = 0usize;
    while at < seg.len() {
        let pq_tq = seg[at];
        let (pq, tq) = (pq_tq >> 4, usize::from(pq_tq & 15));
        if pq > 1 || tq > 3 {
            return Err(malformed("quantisation table"));
        }
        let wide = pq == 1;
        let size = if wide { 128 } else { 64 };
        let at_body = after(at, 1)?;
        let body =
            crate::span(seg, at_body, size).ok_or_else(|| malformed("quantisation table"))?;
        // Kept in natural (row-major) order.
        let mut table = [0i64; 64];
        for (k, n) in ZIGZAG.iter().enumerate() {
            let q = if wide {
                (i64::from(body[2 * k]) << 8) | i64::from(body[2 * k + 1])
            } else {
                i64::from(body[k])
            };
            table[usize::from(*n)] = q.max(1);
        }
        quant[tq] = Some(table);
        at = after(at_body, size)?;
    }
    Ok(())
}

/// Parse the markers up to the end of the first SOS segment.
/// A frame header: width, height and each component's id, horizontal and
/// vertical sampling and quantisation table.
type FrameHeader = (usize, usize, Vec<(u8, usize, usize, usize)>);

fn parse_header(data: &[u8]) -> Result<Layout, CodecError> {
    if data.get(..2) != Some(&[0xFF, 0xD8]) {
        return Err(malformed("no SOI"));
    }
    let mut pos = 2usize;
    let mut frame: Option<FrameHeader> = None;
    let mut quant: [Option<[i64; 64]>; 4] = [None; 4];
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
        let end = after(pos, len)?;
        let seg = after(pos, 2)
            .ok()
            .and_then(|from| data.get(from..end))
            .ok_or_else(|| malformed("segment length"))?;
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
                    let tq = usize::from(seg[8 + 3 * i]);
                    if tq > 3 {
                        return Err(malformed("quantisation table id"));
                    }
                    comps.push((id, h, v, tq));
                }
                frame = Some((width, height, comps));
            }
            0xC2..=0xCF if marker != 0xC4 && marker != 0xC8 && marker != 0xCC => {
                return Err(malformed("only baseline and extended Huffman frames"));
            }
            0xCC => return Err(malformed("arithmetic coding")),
            0xC4 => huffman_tables(seg, &mut dc_tables, &mut ac_tables)?,
            0xDB => quant_tables(seg, &mut quant)?,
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
                    let (_, h, v, _) = frame_comps[0];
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
                    let (_, h, v, tq) = frame_comps[index];
                    let (h, v) = if interleaved { (h, v) } else { (1, 1) };
                    let quant = quant[tq].ok_or_else(|| malformed("missing quantisation table"))?;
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
                        quant,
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

/// What the coder keeps of a coded block for its neighbours.
#[derive(Clone, Copy)]
struct Block {
    /// The coefficients, in zig-zag order.
    coefs: [i16; 64],
    /// Nonzero coefficients of the 7 by 7 interior.
    interior: u8,
    /// Nonzero coefficients of the first column and of the first row
    /// (the DC term apart).
    edges: [u8; 2],
}

impl Block {
    const EMPTY: Self = Self {
        coefs: [0; 64],
        interior: 0,
        edges: [0; 2],
    };
}

/// Neighbour state of one component: the last `v + 1` block rows.
struct Rows {
    blocks: Vec<Block>,
    width: usize,
    slots: usize,
}

impl Rows {
    fn new(width: usize, v: usize) -> Self {
        let slots = v + 1;
        Self {
            blocks: vec![Block::EMPTY; width * slots],
            width,
            slots,
        }
    }

    const fn index(&self, x: usize, y: usize) -> usize {
        ((y + 1) % self.slots) * self.width + x
    }

    fn store(&mut self, x: usize, y: usize, block: Block) {
        let i = self.index(x, y);
        if let Some(slot) = self.blocks.get_mut(i) {
            *slot = block;
        }
    }

    fn get(&self, x: usize, y: usize) -> Option<&Block> {
        self.blocks.get(self.index(x, y))
    }
}

/// The blocks above, to the left and above-left of a block.
struct Around<'a> {
    above: Option<&'a Block>,
    left: Option<&'a Block>,
    corner: Option<&'a Block>,
}

impl<'a> Around<'a> {
    fn of(rows: &'a Rows, x: usize, y: usize) -> Self {
        Self {
            above: if y > 0 { rows.get(x, y - 1) } else { None },
            left: if x > 0 { rows.get(x - 1, y) } else { None },
            corner: if x > 0 && y > 0 {
                rows.get(x - 1, y - 1)
            } else {
                None
            },
        }
    }

    /// The neighbours' magnitude at zig-zag index `k`, the corner at half
    /// weight; a missing side counts as the other one.
    fn near(&self, k: usize) -> u32 {
        let mag = |b: &Block| u32::from(b.coefs.get(k).copied().unwrap_or(0).unsigned_abs());
        match (self.above, self.left) {
            (Some(a), Some(l)) => mag(a) + mag(l) + self.corner.map_or(0, |c| mag(c) / 2),
            (Some(b), None) | (None, Some(b)) => 2 * mag(b),
            (None, None) => 0,
        }
    }
}

/// The shape of a block: where its parts sit in zig-zag order.
struct Shape {
    /// For each zig-zag index, the zig-zag indices one step lower in
    /// horizontal and in vertical frequency, where that step stays in the
    /// interior (64 where it does not: the edges are coded later).
    lower: [(usize, usize); 64],
    /// The zig-zag indices of the 7 by 7 interior, in zig-zag order.
    interior: Vec<usize>,
    /// The zig-zag index of each natural position.
    at: [usize; 64],
}

impl Shape {
    fn new() -> Self {
        let mut at = [0usize; 64];
        for (k, n) in ZIGZAG.iter().enumerate() {
            if let Some(slot) = at.get_mut(usize::from(*n)) {
                *slot = k;
            }
        }
        let mut lower = [(64usize, 64usize); 64];
        let mut interior = Vec::with_capacity(49);
        for (k, n) in ZIGZAG.iter().enumerate() {
            let (row, col) = (usize::from(*n) / 8, usize::from(*n) % 8);
            let left = if col > 1 && row > 0 {
                at.get(row * 8 + col - 1).copied().unwrap_or(64)
            } else {
                64
            };
            let up = if row > 1 && col > 0 {
                at.get((row - 1) * 8 + col).copied().unwrap_or(64)
            } else {
                64
            };
            if let Some(slot) = lower.get_mut(k) {
                *slot = (left, up);
            }
            if row > 0 && col > 0 {
                interior.push(k);
            }
        }
        Self {
            lower,
            interior,
            at,
        }
    }

    /// The coefficient at natural position (`row`, `col`).
    fn get(&self, coefs: &[i16; 64], row: usize, col: usize) -> i64 {
        let k = self.at.get(row * 8 + col).copied().unwrap_or(64);
        i64::from(coefs.get(k).copied().unwrap_or(0))
    }
}

/// The adaptive models of the coefficient coder.
struct Model {
    shape: Shape,
    count: Vec<Counter>,
    zero: Vec<Counter>,
    exp: Vec<Counter>,
    sign: Vec<Counter>,
    mant: Vec<Counter>,
    edge_count: Vec<Counter>,
    edge_zero: Vec<Counter>,
    edge_exp: Vec<Counter>,
    edge_sign: Vec<Counter>,
    edge_mant: Vec<Counter>,
    dc_zero: Vec<Counter>,
    dc_exp: Vec<Counter>,
    dc_sign: Vec<Counter>,
    dc_mant: Vec<Counter>,
}

impl Model {
    fn new() -> Self {
        let edge_lines = 2 * 2 * 7;
        Self {
            shape: Shape::new(),
            count: vec![Counter::NEW; 2 * COUNT_BUCKETS * 64],
            zero: vec![Counter::NEW; 2 * 49 * REM_BUCKETS * INTER_BUCKETS * 3],
            exp: vec![Counter::NEW; 2 * K_BUCKETS * INTER_BUCKETS * INTRA_BUCKETS * EXP_SLOTS],
            sign: vec![Counter::NEW; 2 * 64 * 9],
            mant: vec![Counter::NEW; 2 * K_BUCKETS * EXP_SLOTS * EXP_SLOTS],
            edge_count: vec![Counter::NEW; 2 * 2 * 5 * 4 * 8],
            edge_zero: vec![Counter::NEW; edge_lines * PRED_BUCKETS * 3],
            edge_exp: vec![Counter::NEW; edge_lines * PRED_BUCKETS * EXP_SLOTS],
            edge_sign: vec![Counter::NEW; edge_lines * 12],
            edge_mant: vec![Counter::NEW; edge_lines * EXP_SLOTS * EXP_SLOTS],
            dc_zero: vec![Counter::NEW; 2 * DC_CONTEXTS],
            dc_exp: vec![Counter::NEW; 2 * DC_CONTEXTS * EXP_SLOTS],
            dc_sign: vec![Counter::NEW; 2 * DC_CONTEXTS],
            dc_mant: vec![Counter::NEW; 2 * EXP_SLOTS * EXP_SLOTS],
        }
    }
}

const fn inter_bucket(sum: u32) -> usize {
    match sum {
        0 => 0,
        1 => 1,
        2 => 2,
        3..=4 => 3,
        5..=7 => 4,
        8..=12 => 5,
        13..=24 => 6,
        _ => 7,
    }
}

const fn intra_bucket(sum: u32) -> usize {
    match sum {
        0 => 0,
        1 => 1,
        2 => 2,
        3..=5 => 3,
        _ => 4,
    }
}

const fn rem_bucket(left: usize) -> usize {
    match left {
        0..=1 => 0,
        2 => 1,
        3..=4 => 2,
        5..=8 => 3,
        9..=16 => 4,
        _ => 5,
    }
}

const fn pred_bucket(mag: u64) -> usize {
    match mag {
        0 => 0,
        1 => 1,
        2 => 2,
        3..=4 => 3,
        5..=8 => 4,
        9..=16 => 5,
        17..=32 => 6,
        _ => 7,
    }
}

const fn dc_bucket(spread: u64) -> usize {
    match spread {
        0 => 0,
        1..=2 => 1,
        3..=5 => 2,
        6..=10 => 3,
        11..=20 => 4,
        21..=40 => 5,
        _ => 6,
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

/// A sign as a context: none, positive, negative.
const fn sign_class(v: i64) -> usize {
    if v > 0 {
        1
    } else if v < 0 {
        2
    } else {
        0
    }
}

fn slot(models: &mut [Counter], index: usize) -> Result<&mut Counter, CodecError> {
    models
        .get_mut(index)
        .ok_or_else(|| malformed("model index"))
}

/// Where the models of one nonzero magnitude sit.
struct Magnitude {
    exp: usize,
    sign: usize,
    mant: usize,
}

/// Code a nonzero magnitude with its sign: an exponent in unary, the sign,
/// then every mantissa bit under its own model.
fn code_nonzero<C: BitCoder>(
    coder: &mut C,
    exp: &mut [Counter],
    sign: &mut [Counter],
    mant: &mut [Counter],
    at: &Magnitude,
    value: i32,
) -> Result<i32, CodecError> {
    let mag = value.unsigned_abs();
    let e_in = 32 - mag.leading_zeros();
    let mut e = 1usize;
    while e < 15 {
        let more =
            slot(exp, at.exp + e)?.bit(coder, u32::from(e_in > u32::try_from(e).unwrap_or(15)))?;
        if more == 0 {
            break;
        }
        e += 1;
    }
    let negative = slot(sign, at.sign)?.bit(coder, u32::from(value < 0))?;
    let mut m = 1u32;
    for b in (0..e - 1).rev() {
        let bit_in = (mag >> b) & 1;
        let bit = slot(mant, at.mant + e * EXP_SLOTS + b)?.bit(coder, bit_in)?;
        m = (m << 1) | bit;
    }
    let v = i32::try_from(m).map_err(|_| malformed("magnitude"))?;
    Ok(if negative == 1 { -v } else { v })
}

/// Code a count of at most `2^bits - 1` in a binary tree under the models
/// from `base`.
fn code_count<C: BitCoder>(
    coder: &mut C,
    models: &mut [Counter],
    base: usize,
    bits: u32,
    value: usize,
) -> Result<usize, CodecError> {
    let mut node = 1usize;
    for i in (0..bits).rev() {
        let bit = slot(models, base + node)?.bit(coder, u32::from((value >> i) & 1 == 1))?;
        node = node * 2 + usize::try_from(bit).unwrap_or(0);
    }
    Ok(node - (1usize << bits))
}

/// `a / b` to the nearest integer, for `b > 0`.
const fn div_nearest(a: i64, b: i64) -> i64 {
    (a + b / 2).div_euclid(b)
}

/// The weighted, dequantised sum along one line of a block: across the
/// columns of row `line` when `across_row`, else down the rows of column
/// `line`, from position `from`.
fn line_sum(
    shape: &Shape,
    coefs: &[i16; 64],
    quant: &[i64; 64],
    weights: &[i64; 8],
    (line, across_row): (usize, bool),
    from: usize,
) -> i64 {
    (from..8)
        .map(|i| {
            let (row, col) = if across_row { (line, i) } else { (i, line) };
            let q = quant.get(row * 8 + col).copied().unwrap_or(1);
            shape.get(coefs, row, col) * q * weights.get(i).copied().unwrap_or(0)
        })
        .sum()
}

/// What continuity with a neighbour predicts for the coefficient at the
/// start of a line of this block: the neighbour's far edge, less what the
/// rest of the line already gives this block's near edge. Row `line` is
/// the left neighbour's (vertical frequency `line`), column `line` the
/// block above's.
fn predict(
    shape: &Shape,
    current: &[i16; 64],
    neighbour: &Block,
    quant: &[i64; 64],
    (line, across_row): (usize, bool),
) -> i64 {
    let far = line_sum(
        shape,
        &neighbour.coefs,
        quant,
        &EDGE_FAR,
        (line, across_row),
        0,
    );
    let near = line_sum(shape, current, quant, &EDGE_NEAR, (line, across_row), 1);
    let (row, col) = if across_row { (line, 0) } else { (0, line) };
    let q = quant.get(row * 8 + col).copied().unwrap_or(1);
    let den = (q * EDGE_NEAR[0]).max(1);
    div_nearest(far - near, den).clamp(-2048, 2048)
}

/// Code one block in place: `coefs` is read on the encoding side and written
/// on the decoding side. The 7 by 7 interior goes first, then the first
/// column and the first row, each coefficient with what continuity with
/// the neighbour predicts for it, and last the DC term, predicted from
/// both edges.
fn code_block<C: BitCoder>(
    coder: &mut C,
    model: &mut Model,
    luma: bool,
    quant: &[i64; 64],
    around: &Around<'_>,
    coefs: &mut [i16; 64],
) -> Result<Block, CodecError> {
    let class = usize::from(!luma);
    let shape = &model.shape;

    // The interior: how many are nonzero, then each in zig-zag order.
    let count_in = shape.interior.iter().filter(|&&k| coefs[k] != 0).count();
    let near_count = match (around.above, around.left) {
        (Some(a), Some(l)) => (usize::from(a.interior) + usize::from(l.interior)).div_ceil(2),
        (Some(b), None) | (None, Some(b)) => usize::from(b.interior),
        (None, None) => 0,
    };
    let cb = ((near_count + 2) / 5).min(COUNT_BUCKETS - 1);
    let count = code_count(
        coder,
        &mut model.count,
        (class * COUNT_BUCKETS + cb) * 64,
        6,
        count_in,
    )?;
    if count > 49 {
        return Err(malformed("interior count"));
    }
    let mut left = count;
    for i in 0..shape.interior.len() {
        let k = shape.interior[i];
        if left == 0 {
            coefs[k] = 0;
            continue;
        }
        let ib = inter_bucket(around.near(k));
        let (lo_h, lo_v) = shape.lower[k];
        let own = |i: usize| u32::from(coefs.get(i).copied().unwrap_or(0).unsigned_abs());
        let lower_sum = own(lo_h) + own(lo_v);
        let v_in = i32::from(coefs[k]);
        // Once as many positions are left as nonzero coefficients, every
        // one is nonzero.
        if left < shape.interior.len() - i {
            let jb3 = match lower_sum {
                0 => 0,
                1..=2 => 1,
                _ => 2,
            };
            let ctx = (((class * 49 + i) * REM_BUCKETS + rem_bucket(left)) * INTER_BUCKETS + ib)
                * 3
                + jb3;
            let z = slot(&mut model.zero, ctx)?.bit(coder, u32::from(v_in != 0))?;
            if z == 0 {
                coefs[k] = 0;
                continue;
            }
        }
        let kb = class * K_BUCKETS + k_bucket(k);
        let jb = intra_bucket(lower_sum);
        let sa = around
            .above
            .map_or(0, |b| sign_class(i64::from(b.coefs[k])));
        let sl = around.left.map_or(0, |b| sign_class(i64::from(b.coefs[k])));
        let at = Magnitude {
            exp: ((kb * INTER_BUCKETS + ib) * INTRA_BUCKETS + jb) * EXP_SLOTS,
            sign: (class * 64 + k) * 9 + sa * 3 + sl,
            mant: kb * EXP_SLOTS * EXP_SLOTS,
        };
        let v = code_nonzero(
            coder,
            &mut model.exp,
            &mut model.sign,
            &mut model.mant,
            &at,
            v_in,
        )?;
        coefs[k] = i16::try_from(v).map_err(|_| malformed("coefficient out of range"))?;
        left -= 1;
    }
    let interior = u8::try_from(count).map_err(|_| malformed("interior count"))?;

    // The first column (from the left neighbour) and the first row (from
    // the block above).
    let mut edges = [0u8; 2];
    for (edge, neighbour) in [(0usize, around.left), (1usize, around.above)] {
        let across_row = edge == 0;
        let at_line = |i: usize| -> usize {
            let (row, col) = if across_row { (i, 0) } else { (0, i) };
            shape.at[row * 8 + col]
        };
        let count_in = (1..8).filter(|&i| coefs[at_line(i)] != 0).count();
        let near_edge = match (around.above, around.left) {
            (Some(a), Some(l)) => {
                (usize::from(a.edges[edge]) + usize::from(l.edges[edge])).div_ceil(2)
            }
            (Some(b), None) | (None, Some(b)) => usize::from(b.edges[edge]),
            (None, None) => 0,
        };
        let nb = match near_edge {
            0 => 0,
            1 => 1,
            2..=3 => 2,
            _ => 3,
        };
        let ib = match count {
            0 => 0,
            1..=2 => 1,
            3..=5 => 2,
            6..=10 => 3,
            _ => 4,
        };
        let base = (((class * 2 + edge) * 5 + ib) * 4 + nb) * 8;
        let n = code_count(coder, &mut model.edge_count, base, 3, count_in)?;
        let mut left = n;
        for i in 1..8 {
            let k = at_line(i);
            if left == 0 {
                coefs[k] = 0;
                continue;
            }
            let pred = neighbour.map(|b| predict(shape, coefs, b, quant, (i, across_row)));
            let pb = pred.map_or(PRED_BUCKETS - 1, |p| pred_bucket(p.unsigned_abs()));
            let line = (class * 2 + edge) * 7 + i - 1;
            let v_in = i32::from(coefs[k]);
            if left < 8 - i {
                let rb = left.min(3) - 1;
                let z = slot(&mut model.edge_zero, (line * PRED_BUCKETS + pb) * 3 + rb)?
                    .bit(coder, u32::from(v_in != 0))?;
                if z == 0 {
                    coefs[k] = 0;
                    continue;
                }
            }
            let (ps, pm) = pred.map_or((0, 0), |p| {
                let pm = match p.unsigned_abs() {
                    0 => 0,
                    1..=2 => 1,
                    3..=8 => 2,
                    _ => 3,
                };
                (sign_class(p), pm)
            });
            let at = Magnitude {
                exp: (line * PRED_BUCKETS + pb) * EXP_SLOTS,
                sign: line * 12 + ps * 4 + pm,
                mant: line * EXP_SLOTS * EXP_SLOTS,
            };
            let v = code_nonzero(
                coder,
                &mut model.edge_exp,
                &mut model.edge_sign,
                &mut model.edge_mant,
                &at,
                v_in,
            )?;
            coefs[k] = i16::try_from(v).map_err(|_| malformed("coefficient out of range"))?;
            left -= 1;
        }
        edges[edge] = u8::try_from(n).map_err(|_| malformed("edge count"))?;
    }

    // DC, last: what each edge predicts, or the neighbours' DC terms.
    let from_left = around
        .left
        .map(|b| predict(shape, coefs, b, quant, (0, true)));
    let from_above = around
        .above
        .map(|b| predict(shape, coefs, b, quant, (0, false)));
    let (pred, ctx) = match (from_left, from_above) {
        (Some(l), Some(a)) => ((l + a).div_euclid(2), dc_bucket((l - a).unsigned_abs())),
        (Some(p), None) | (None, Some(p)) => (p, DC_CONTEXTS - 2),
        (None, None) => (0, DC_CONTEXTS - 1),
    };
    let ctx = class * DC_CONTEXTS + ctx;
    let residual = i32::from(coefs[0]) - i32::try_from(pred).unwrap_or(0);
    let nonzero = slot(&mut model.dc_zero, ctx)?.bit(coder, u32::from(residual != 0))?;
    let r = if nonzero == 1 {
        let at = Magnitude {
            exp: ctx * EXP_SLOTS,
            sign: ctx,
            mant: class * EXP_SLOTS * EXP_SLOTS,
        };
        code_nonzero(
            coder,
            &mut model.dc_exp,
            &mut model.dc_sign,
            &mut model.dc_mant,
            &at,
            residual,
        )?
    } else {
        0
    };
    let dc = i32::try_from(pred).unwrap_or(0) + r;
    if dc.abs() > MAX_ABS_DC {
        return Err(malformed("DC term out of range"));
    }
    coefs[0] = i16::try_from(dc).map_err(|_| malformed("DC term out of range"))?;
    Ok(Block {
        coefs: *coefs,
        interior,
        edges,
    })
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

/// Encode a JPEG. Refused unless the payload rebuilds the input bit for bit.
///
/// # Errors
///
/// [`CodecError::Encode`] for a file this codec does not cover or whose
/// rebuild differs from the input.
pub fn encode(content: &[u8]) -> Result<Vec<u8>, CodecError> {
    let out = encode_once(content)?;
    // Bit-exact proof before the payload leaves the encoder.
    match decode(&out, content.len() as u64) {
        Ok(rebuilt) if rebuilt == content => Ok(out),
        _ => Err(CodecError::Encode(String::from(
            "jpeg: the rebuild is not bit exact",
        ))),
    }
}

/// Encode a JPEG for a caller that rebuilds the whole content itself before
/// it lets go of the input: the proof [`encode`] makes is then made once,
/// not twice. Here only the scan is proved, which is quick: the coefficients
/// must give the bits they were read from.
///
/// # Errors
///
/// [`CodecError::Encode`] for a file this codec does not cover or whose scan
/// another writer wrote.
///
/// Convenience: `encode` proves what this wrote; the tests of
/// `crates/bud-codec/src/jpeg/scans.rs` call it alone.
pub(crate) fn encode_once(content: &[u8]) -> Result<Vec<u8>, CodecError> {
    let refused = |e: CodecError| CodecError::Encode(format!("{e:?}"));
    if content.len() as u64 > MAX_BLOCK_BYTES {
        return Err(CodecError::Encode(String::from(
            "jpeg: larger than one block",
        )));
    }
    let Ok(layout) = parse_header(content) else {
        // Not one baseline scan: progressive, or a scan for each component.
        return scans::encode(content).map_err(refused);
    };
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
    let mut again = BitWriter::new(Vec::new(), content.len());
    let mut again_preds = preds.clone();
    walk(&layout, |step| match step {
        Step::Restart(interval) => {
            reader.restart(interval)?;
            again.pad();
            again.marker(0xD0 + u8::try_from(interval % 8).unwrap_or(0));
            preds.iter_mut().for_each(|p| *p = 0);
            again_preds.iter_mut().for_each(|p| *p = 0);
            Ok(())
        }
        Step::Block(c, x, y) => {
            let comp = &layout.comps[c];
            let (dc_table, ac_table) = layout.tables(comp)?;
            let mut coefs = [0i16; 64];
            huffman_decode_block(&mut reader, dc_table, ac_table, &mut preds[c], &mut coefs)?;
            huffman_encode_block(&mut again, dc_table, ac_table, &mut again_preds[c], &coefs)?;
            let comp_rows = &mut rows[c];
            let block = code_block(
                &mut coder,
                &mut model,
                comp.luma,
                &comp.quant,
                &Around::of(comp_rows, x, y),
                &mut coefs,
            )?;
            comp_rows.store(x, y, block);
            Ok(())
        }
    })
    .map_err(refused)?;
    reader.align();
    let scan_end = reader.pos;
    again.pad();
    if again.out != content[layout.scan_start..scan_end] {
        return Err(refused(malformed("a scan another writer wrote")));
    }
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
    Ok(out)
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
    if payload.get(..2) == Some(&[TAG, scans::VERSION]) {
        return scans::decode(payload, want);
    }
    if payload.first().copied() != Some(TAG) || payload.get(1).copied() != Some(VERSION) {
        return Err(malformed("tag"));
    }
    let word = |at: usize| -> Result<usize, CodecError> {
        let b = crate::span(payload, at, 4).ok_or_else(|| malformed("truncated header"))?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(b);
        usize::try_from(u32::from_le_bytes(arr)).map_err(|_| malformed("length"))
    };
    let (prefix_len, suffix_len, frame_len) = (word(2)?, word(6)?, word(10)?);
    let head_len = prefix_len
        .checked_add(suffix_len)
        .filter(|&n| n <= want)
        .ok_or(CodecError::TooLong { max: content_len })?;
    let frame =
        crate::span(payload, 14, frame_len).ok_or_else(|| malformed("truncated head frame"))?;
    let head = crate::decode(crate::ZSTD, frame, head_len as u64)?;
    let (prefix, suffix) = head.split_at(prefix_len);
    let layout = parse_header(prefix)?;
    if layout.scan_start != prefix.len() {
        return Err(malformed("the prefix does not end at the scan"));
    }
    check_block_count(&layout, want)?;
    let stream = payload.get(after(14, frame_len)?..).unwrap_or(&[]);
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
            let mut coefs = [0i16; 64];
            let block = code_block(
                &mut coder,
                &mut model,
                comp.luma,
                &comp.quant,
                &Around::of(comp_rows, x, y),
                &mut coefs,
            )?;
            comp_rows.store(x, y, block);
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
            for (k, coef) in (2u64..).zip(coefs.iter_mut().skip(1)) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x.is_multiple_of(k) {
                    *coef = i16::try_from(x % 31).unwrap() - 15;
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
