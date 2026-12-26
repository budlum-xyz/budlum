//! Files that send their coefficients in several scans: progressive JPEGs,
//! and sequential ones with a scan for each component.
//!
//! The scans only say in which order, and how many bits at a time, the same
//! coefficients travel. So they are read into one array, coded block by
//! block like those of a baseline file, and sent again scan by scan under
//! the file's own tables. A run of empty blocks ends where libjpeg ends it;
//! a scan that ends its runs elsewhere carries the places.
//!
//! Payload: `5`, version `3`, `u32` length of the head (every byte outside
//! the scans' data), `u32` length of the places, `u32` length of the zstd
//! frame of both, that frame, then the range-coded coefficients, component
//! after component. The places are `u32`s: for every scan 0, or one more
//! than their count and then each less the one before it.

use super::{
    be16, category, code_block, extend, huffman_decode_block, huffman_encode_block, huffman_tables,
    malformed, quant_tables, Around, BitReader, BitWriter, Huffman, Model, Rows, MAX_ABS_DC,
    MAX_AC_CATEGORY, MAX_DC_CATEGORY, TAG,
};
use crate::rc::{BitCoder, RangeDecoder, RangeEncoder};
use crate::CodecError;

pub(super) const VERSION: u8 = 3;
/// The most blocks of a picture: 89 megapixels with halved colour.
const MAX_BLOCKS: usize = 1 << 21;
/// The longest run of empty blocks one code says.
const MAX_RUN: u32 = 0x7FFF;
/// Past so many held correction bits libjpeg ends a run.
const MAX_HELD: usize = 1000 - 64 + 1;
/// The most scans of a file; libjpeg writes ten.
const MAX_SCANS: usize = 256;
/// The most blocks all scans of a file visit together: an empty scan costs
/// a hostile file nothing.
const MAX_VISITS: usize = 1 << 25;
/// Bytes the places may take beside the content's own length.
const MORE_PLACES: usize = 4 * MAX_SCANS;

pub(super) type Coefs = [i16; 64];

/// One component of the frame.
///
/// Convenience: the type of a public field of `Photograph`, which
/// `crates/bud-mix/src/photo.rs` reads.
pub struct Component {
    id: u8,
    h: usize,
    v: usize,
    pub(super) quant: usize,
    /// Samples across and down.
    pub(super) sides: (usize, usize),
    /// Blocks a scan of this component alone sends, across and down.
    alone: (usize, usize),
    /// Blocks across and down with those that fill the last MCUs.
    pub(super) all: (usize, usize),
}

pub(super) struct Frame {
    progressive: bool,
    mcus: (usize, usize),
    pub(super) comps: Vec<Component>,
}

impl Frame {
    fn read(seg: &[u8], progressive: bool) -> Result<Self, CodecError> {
        if seg.len() < 6 || seg[0] != 8 {
            return Err(malformed("only 8-bit precision"));
        }
        let (height, width) = (be16(seg, 1)?, be16(seg, 3)?);
        let n = usize::from(seg[5]);
        if height == 0 || width == 0 || n == 0 || n > 4 || seg.len() != 6 + 3 * n {
            return Err(malformed("frame header"));
        }
        let mut sides = Vec::new();
        for c in seg[6..].as_chunks::<3>().0 {
            let (h, v, quant) = (
                usize::from(c[1] >> 4),
                usize::from(c[1] & 15),
                usize::from(c[2]),
            );
            if !(1..=4).contains(&h) || !(1..=4).contains(&v) || quant > 3 {
                return Err(malformed("sampling factors"));
            }
            // A component on its own is sent block by block.
            sides.push((c[0], if n == 1 { (1, 1) } else { (h, v) }, quant));
        }
        let across = sides.iter().map(|s| s.1 .0).max().unwrap_or(1);
        let down = sides.iter().map(|s| s.1 .1).max().unwrap_or(1);
        let mcus = (width.div_ceil(8 * across), height.div_ceil(8 * down));
        let comps = sides
            .into_iter()
            .map(|(id, (h, v), quant)| {
                let own = ((width * h).div_ceil(across), (height * v).div_ceil(down));
                Component {
                    id,
                    h,
                    v,
                    quant,
                    sides: own,
                    alone: (own.0.div_ceil(8), own.1.div_ceil(8)),
                    all: (mcus.0 * h, mcus.1 * v),
                }
            })
            .collect();
        Ok(Self {
            progressive,
            mcus,
            comps,
        })
    }

    /// Room for every coefficient. A block costs at least a bit of its file.
    fn room(&self, content_len: usize) -> Result<Vec<Vec<Coefs>>, CodecError> {
        let blocks: usize = self.comps.iter().map(|c| c.all.0 * c.all.1).sum();
        if blocks > MAX_BLOCKS.min(content_len.saturating_mul(8).saturating_add(64)) {
            return Err(malformed("more blocks than the content can carry"));
        }
        Ok(self
            .comps
            .iter()
            .map(|c| vec![[0; 64]; c.all.0 * c.all.1])
            .collect())
    }
}

/// What a scan sends: its components with their tables, the coefficients
/// from the first to the last, and which of their bits.
struct Scan {
    /// The component, its DC table and its AC table.
    comps: Vec<(usize, usize, usize)>,
    from: usize,
    to: usize,
    /// The bit the scan before sent last; 0 for a first scan.
    high: u8,
    low: u8,
}

/// The state the marker segments leave.
#[derive(Default)]
pub(super) struct Header {
    frame: Option<Frame>,
    pub(super) quant: [Option<[i64; 64]>; 4],
    dc: [Option<Huffman>; 4],
    ac: [Option<Huffman>; 4],
    restart: usize,
}

impl Header {
    /// Read the segments at `pos` up to a scan's data, or up to the end of
    /// the image (`None`).
    fn next(&mut self, data: &[u8], pos: &mut usize) -> Result<Option<Scan>, CodecError> {
        loop {
            let mut at = *pos;
            if data.get(at).copied() != Some(0xFF) {
                return Err(malformed("expected a marker"));
            }
            while data.get(at).copied() == Some(0xFF) {
                at += 1;
            }
            let marker = *data.get(at).ok_or_else(|| malformed("truncated marker"))?;
            at += 1;
            match marker {
                0xD9 => return Ok(None),
                0xD8 | 0x01 | 0xD0..=0xD7 | 0x00 => return Err(malformed("unexpected marker")),
                _ => {}
            }
            let len = be16(data, at)?;
            let end = super::after(at, len)?;
            let seg = super::after(at, 2)
                .ok()
                .and_then(|from| data.get(from..end))
                .ok_or_else(|| malformed("segment length"))?;
            *pos = end;
            match marker {
                0xC0..=0xC2 if self.frame.is_none() => {
                    self.frame = Some(Frame::read(seg, marker == 0xC2)?);
                }
                0xC4 => huffman_tables(seg, &mut self.dc, &mut self.ac)?,
                0xDB => quant_tables(seg, &mut self.quant)?,
                0xDD if seg.len() == 2 => self.restart = be16(seg, 0)?,
                0xDA => return self.scan(seg).map(Some),
                0xC0..=0xCF | 0xDC..=0xDF => return Err(malformed("a frame of another kind")),
                _ => {}
            }
        }
    }

    fn scan(&self, seg: &[u8]) -> Result<Scan, CodecError> {
        let frame = self.frame()?;
        let n = usize::from(*seg.first().ok_or_else(|| malformed("scan header"))?);
        if !(1..=4).contains(&n) || seg.len() != 4 + 2 * n {
            return Err(malformed("scan header"));
        }
        let mut comps: Vec<(usize, usize, usize)> = Vec::new();
        for c in seg[1..=2 * n].as_chunks::<2>().0 {
            let index = frame.comps.iter().position(|f| f.id == c[0]);
            let index = index.ok_or_else(|| malformed("scan component not in the frame"))?;
            let tables = (usize::from(c[1] >> 4), usize::from(c[1] & 15));
            if tables.0 > 3 || tables.1 > 3 || comps.iter().any(|s| s.0 == index) {
                return Err(malformed("scan header"));
            }
            comps.push((index, tables.0, tables.1));
        }
        let (from, to, bits) = (seg[1 + 2 * n], seg[2 + 2 * n], seg[3 + 2 * n]);
        let scan = Scan {
            comps,
            from: usize::from(from),
            to: usize::from(to),
            high: bits >> 4,
            low: bits & 15,
        };
        let sound = if frame.progressive {
            let band = if scan.from == 0 {
                scan.to == 0
            } else {
                scan.from <= scan.to && scan.to < 64 && n == 1
            };
            band && scan.low < 14 && (scan.high == 0 || scan.high == scan.low + 1)
        } else {
            (from, to, bits) == (0, 63, 0)
        };
        if sound {
            Ok(scan)
        } else {
            Err(malformed("scan script"))
        }
    }

    /// Add the blocks `scan` visits to `visits`.
    fn visit(&self, scan: &Scan, visits: &mut usize) -> Result<(), CodecError> {
        let blocks = |s: &(usize, usize, usize)| {
            let c = &self.frame.as_ref()?.comps[s.0];
            Some(c.all.0 * c.all.1)
        };
        *visits += scan.comps.iter().filter_map(blocks).sum::<usize>();
        if *visits > MAX_VISITS {
            return Err(malformed("the scans visit too many blocks"));
        }
        Ok(())
    }

    pub(super) fn frame(&self) -> Result<&Frame, CodecError> {
        self.frame
            .as_ref()
            .ok_or_else(|| malformed("scan before frame"))
    }

    fn dc(&self, k: usize) -> Result<&Huffman, CodecError> {
        self.dc[k]
            .as_ref()
            .ok_or_else(|| malformed("missing DC table"))
    }

    fn ac(&self, k: usize) -> Result<&Huffman, CodecError> {
        self.ac[k]
            .as_ref()
            .ok_or_else(|| malformed("missing AC table"))
    }

    /// Walk the blocks of `scan` in the order it sends them: before a
    /// restart `None`, else its place in the scan's components and in the
    /// component's blocks.
    fn walk(
        &self,
        scan: &Scan,
        mut step: impl FnMut(Option<(usize, usize)>) -> Result<(), CodecError>,
    ) -> Result<(), CodecError> {
        let frame = self.frame()?;
        let one = (scan.comps.len() == 1).then(|| &frame.comps[scan.comps[0].0]);
        let (across, down) = one.map_or(frame.mcus, |c| c.alone);
        let mut left = self.restart;
        for y in 0..down {
            for x in 0..across {
                if self.restart > 0 {
                    if left == 0 {
                        step(None)?;
                        left = self.restart;
                    }
                    left -= 1;
                }
                if let Some(c) = one {
                    step(Some((0, y * c.all.0 + x)))?;
                    continue;
                }
                for (k, s) in scan.comps.iter().enumerate() {
                    let c = &frame.comps[s.0];
                    for v in 0..c.v {
                        for h in 0..c.h {
                            step(Some((k, (y * c.v + v) * c.all.0 + x * c.h + h)))?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Reads one scan.
struct ScanReader<'r, 'a> {
    bits: &'r mut BitReader<'a>,
    preds: [i32; 4],
    /// Empty blocks still to come.
    run: u32,
    /// The block before this one ended a run.
    ended: bool,
    /// The blocks after which a run ended although the next one is empty.
    cuts: Vec<u32>,
    /// Blocks read.
    count: u32,
}

impl ScanReader<'_, '_> {
    /// Read how many blocks a run has whose code says `r`.
    fn begin(&mut self, r: u32, first: bool) -> Result<(), CodecError> {
        if first && self.ended {
            self.cuts.push(self.count - 1);
        }
        self.run = (1 << r) + self.bits.receive(r)?;
        Ok(())
    }

    fn ac_first(&mut self, ac: &Huffman, s: &Scan, block: &mut Coefs) -> Result<(), CodecError> {
        let mut k = s.from;
        let mut first = true;
        while self.run == 0 && k <= s.to {
            let symbol = u32::from(ac.decode(self.bits)?);
            let (r, size) = (symbol >> 4, symbol & 15);
            if size == 0 && r < 15 {
                self.begin(r, first)?;
                break;
            }
            first = false;
            k += r as usize;
            if size > 0 {
                if k > s.to || size > MAX_AC_CATEGORY {
                    return Err(malformed("coefficient past the band"));
                }
                let v = extend(self.bits.receive(size)?, size) << s.low;
                block[k] = i16::try_from(v).map_err(|_| malformed("AC"))?;
            }
            k += 1;
        }
        self.end();
        Ok(())
    }

    fn ac_again(&mut self, ac: &Huffman, s: &Scan, block: &mut Coefs) -> Result<(), CodecError> {
        let bit = 1i16 << s.low;
        let mut k = s.from;
        let mut first = true;
        while self.run == 0 && k <= s.to {
            let symbol = u32::from(ac.decode(self.bits)?);
            let (mut r, size) = (symbol >> 4, symbol & 15);
            if size == 0 && r < 15 {
                self.begin(r, first)?;
                break;
            }
            first = false;
            let new = match size {
                0 => 0,
                1 if self.bits.bit()? == 1 => bit,
                1 => -bit,
                _ => return Err(malformed("a refined coefficient grew")),
            };
            // Over the coefficients that are there and `r` that are not.
            while k <= s.to {
                if block[k] != 0 {
                    self.correct(&mut block[k], bit)?;
                } else if r == 0 {
                    break;
                } else {
                    r -= 1;
                }
                k += 1;
            }
            if new != 0 {
                *block[..=s.to]
                    .get_mut(k)
                    .ok_or_else(|| malformed("coefficient past the band"))? = new;
            }
            k += 1;
        }
        if self.run > 0 {
            for c in block.iter_mut().take(s.to + 1).skip(k).filter(|c| **c != 0) {
                self.correct(c, bit)?;
            }
        }
        self.end();
        Ok(())
    }

    fn correct(&mut self, c: &mut i16, bit: i16) -> Result<(), CodecError> {
        if self.bits.bit()? == 1 {
            if c.unsigned_abs() & bit.unsigned_abs() != 0 {
                return Err(malformed("a bit sent twice"));
            }
            *c += if *c < 0 { -bit } else { bit };
        }
        Ok(())
    }

    /// The block is read.
    fn end(&mut self) {
        self.ended = self.run == 1;
        self.run = self.run.saturating_sub(1);
    }
}

/// Read the data of `scan` into `coefs`. Returns the places where its runs
/// end although the next block is empty.
fn read(
    header: &Header,
    scan: &Scan,
    bits: &mut BitReader<'_>,
    coefs: &mut [Vec<Coefs>],
) -> Result<Vec<u32>, CodecError> {
    let progressive = header.frame()?.progressive;
    let mut interval = 0u32;
    let mut r = ScanReader {
        bits,
        preds: [0; 4],
        run: 0,
        ended: false,
        cuts: Vec::new(),
        count: 0,
    };
    header.walk(scan, |at| {
        let Some((k, at)) = at else {
            if r.run > 0 {
                return Err(malformed("a run past a restart"));
            }
            r.bits.restart(interval)?;
            interval = interval.wrapping_add(1);
            r.preds = [0; 4];
            r.ended = false;
            return Ok(());
        };
        let (c, dc, ac) = scan.comps[k];
        let block = &mut coefs[c][at];
        if !progressive {
            huffman_decode_block(
                r.bits,
                header.dc(dc)?,
                header.ac(ac)?,
                &mut r.preds[k],
                block,
            )?;
        } else if scan.from > 0 {
            if scan.high == 0 {
                r.ac_first(header.ac(ac)?, scan, block)?;
            } else {
                r.ac_again(header.ac(ac)?, scan, block)?;
            }
        } else if scan.high > 0 {
            block[0] |= (r.bits.bit()? as i16) << scan.low;
        } else {
            let size = u32::from(header.dc(dc)?.decode(r.bits)?);
            if size > MAX_DC_CATEGORY {
                return Err(malformed("DC category"));
            }
            r.preds[k] += extend(r.bits.receive(size)?, size);
            let v = r.preds[k] << scan.low;
            if v.abs() > MAX_ABS_DC {
                return Err(malformed("DC term out of range"));
            }
            block[0] = v as i16;
        }
        r.count += 1;
        Ok(())
    })?;
    if r.run > 0 {
        return Err(malformed("a run past the scan"));
    }
    Ok(r.cuts)
}

/// The runs of empty blocks a writer holds back, with the correction bits
/// that follow their code.
#[derive(Default)]
struct Runs {
    run: u32,
    held: Vec<bool>,
}

fn put_bits(writer: &mut BitWriter, bits: &mut Vec<bool>) {
    for b in bits.drain(..) {
        writer.put(u32::from(b), 1);
    }
}

impl Runs {
    fn flush(&mut self, writer: &mut BitWriter, ac: &Huffman) -> Result<(), CodecError> {
        if self.run > 0 {
            let size = self.run.ilog2();
            ac.encode(writer, (size << 4) as u8)?;
            writer.put(self.run, size);
            self.run = 0;
            put_bits(writer, &mut self.held);
        }
        Ok(())
    }
}

/// Write the coefficients `scan` sends, its runs ended at `cuts` or, without
/// them, where libjpeg ends them.
fn write(
    header: &Header,
    scan: &Scan,
    coefs: &[Vec<Coefs>],
    writer: &mut BitWriter,
    cuts: Option<&[u32]>,
) -> Result<(), CodecError> {
    let progressive = header.frame()?.progressive;
    let (mut interval, mut preds, mut runs) = (0u32, [0i32; 4], Runs::default());
    let (mut count, mut next) = (0u32, cuts.unwrap_or_default().iter().peekable());
    // Correction bits of this block that no code carries yet.
    let mut own: Vec<bool> = Vec::new();
    let ac_table = header.ac(scan.comps[0].2);
    header.walk(scan, |at| {
        let Some((k, at)) = at else {
            if runs.run > 0 {
                runs.flush(writer, header.ac(scan.comps[0].2)?)?;
            }
            writer.pad();
            writer.marker(0xD0 + (interval % 8) as u8);
            interval = interval.wrapping_add(1);
            preds = [0; 4];
            return writer.check();
        };
        let (c, dc, ac) = scan.comps[k];
        let block = &coefs[c][at];
        if !progressive {
            return huffman_encode_block(
                writer,
                header.dc(dc)?,
                header.ac(ac)?,
                &mut preds[k],
                block,
            );
        }
        if scan.from == 0 {
            let v = i32::from(block[0]) >> scan.low;
            if scan.high > 0 {
                writer.put((v & 1) as u32, 1);
            } else {
                let (size, bits) = category(v - preds[k]);
                preds[k] = v;
                header.dc(dc)?.encode(writer, size as u8)?;
                writer.put(bits, size);
            }
            return writer.check();
        }
        let ac = header.ac(ac)?;
        let mag = |c: i16| c.unsigned_abs() >> scan.low;
        let band = &block[scan.from..=scan.to];
        let again = scan.high > 0;
        // Past the last new coefficient no code carries the zeros.
        let last = if again {
            band.iter().rposition(|&c| mag(c) == 1)
        } else {
            Some(63)
        };
        let mut zeros = 0u32;
        for (i, &c) in band.iter().enumerate() {
            let m = mag(c);
            if m == 0 {
                zeros += 1;
                continue;
            }
            while zeros > 15 && last.is_some_and(|l| i <= l) {
                runs.flush(writer, ac)?;
                ac.encode(writer, 0xF0)?;
                zeros -= 16;
                put_bits(writer, &mut own);
            }
            if again && m > 1 {
                own.push(m & 1 == 1);
                continue;
            }
            runs.flush(writer, ac)?;
            let (size, bits) = category(if c < 0 { -i32::from(m) } else { i32::from(m) });
            if size > MAX_AC_CATEGORY {
                return Err(malformed("AC value too large"));
            }
            ac.encode(writer, (zeros << 4 | size) as u8)?;
            writer.put(bits, size);
            put_bits(writer, &mut own);
            zeros = 0;
        }
        if zeros > 0 || !own.is_empty() {
            runs.run += 1;
            runs.held.append(&mut own);
            let full = match cuts {
                Some(_) => next.next_if(|n| **n == count).is_some(),
                None => runs.held.len() > MAX_HELD,
            };
            if full || runs.run == MAX_RUN {
                runs.flush(writer, ac)?;
            }
        }
        count += 1;
        writer.check()
    })?;
    if runs.run > 0 {
        runs.flush(writer, ac_table?)?;
    }
    writer.pad();
    writer.check()
}

/// Code every block, component after component.
fn code<C: BitCoder>(
    coder: &mut C,
    header: &Header,
    coefs: &mut [Vec<Coefs>],
) -> Result<(), CodecError> {
    let mut model = Model::new();
    for (c, (comp, blocks)) in header.frame()?.comps.iter().zip(coefs).enumerate() {
        let quant =
            header.quant[comp.quant].ok_or_else(|| malformed("missing quantisation table"))?;
        let mut rows = Rows::new(comp.all.0, 1);
        for (i, block) in blocks.iter_mut().enumerate() {
            let (x, y) = (i % comp.all.0, i / comp.all.0);
            let coded = code_block(
                coder,
                &mut model,
                c == 0,
                &quant,
                &Around::of(&rows, x, y),
                block,
            )?;
            rows.store(x, y, coded);
        }
    }
    Ok(())
}

/// One component of a photograph: how many blocks it has across and down,
/// what they were quantised with, and their coefficients in zigzag order.
pub struct Plane {
    /// Blocks across.
    pub across: usize,
    /// Blocks down.
    pub down: usize,
    /// Of the blocks down, those of one row of the whole picture.
    pub each: usize,
    /// The quantiser, in natural order.
    pub quant: [i32; 64],
    /// The blocks, row after row.
    pub blocks: Vec<Coefs>,
}

/// A photograph's coefficients, open to another model than this crate's.
pub struct Photograph {
    file: Apart,
}

impl Photograph {
    /// Take a photograph apart; every scan its coefficients give was compared
    /// with the one that was read.
    ///
    /// # Errors
    ///
    /// For what is no JPEG, and for one of a kind no scan here gives back.
    pub fn open(content: &[u8]) -> Result<Self, CodecError> {
        Ok(Self {
            file: apart(content, true)?,
        })
    }

    /// The planes; the photograph holds none until [`Photograph::put`].
    ///
    /// # Errors
    ///
    /// For a missing quantisation table.
    pub fn take(&mut self) -> Result<Vec<Plane>, CodecError> {
        let frame = self.file.header.frame()?;
        let mut out = Vec::new();
        for (c, comp) in frame.comps.iter().enumerate() {
            let quant = self.file.header.quant[comp.quant]
                .ok_or_else(|| malformed("missing quantisation table"))?;
            out.push(Plane {
                across: comp.all.0,
                down: comp.all.1,
                each: comp.v,
                quant: quant.map(|q| q.clamp(1, 65_535) as i32),
                blocks: std::mem::take(&mut self.file.coefs[c]),
            });
        }
        Ok(out)
    }

    /// Give the planes back.
    pub fn put(&mut self, planes: Vec<Plane>) {
        for (to, plane) in self.file.coefs.iter_mut().zip(planes) {
            *to = plane.blocks;
        }
    }

    /// The payload that begins with `start` and ends with `coded`.
    ///
    /// # Errors
    ///
    /// For a head too long to say.
    pub fn pack(self, start: &[u8], coded: &[u8]) -> Result<Vec<u8>, CodecError> {
        pack(start, self.file, coded)
    }

    /// What [`Photograph::pack`] put behind the start: the photograph, its
    /// coefficients all nothing, and what codes them.
    ///
    /// # Errors
    ///
    /// For a head that is none.
    pub fn unpack(rest: &[u8], want: usize) -> Result<(Self, &[u8]), CodecError> {
        unpack(rest, want).map(|(file, coded)| (Self { file }, coded))
    }

    /// The file of `want` bytes again.
    ///
    /// # Errors
    ///
    /// For coefficients the file's own tables cannot say.
    pub fn close(&self, want: usize) -> Result<Vec<u8>, CodecError> {
        together(&self.file, want)
    }
}

/// A file taken apart: every byte outside its scans' data, the places where
/// their runs end, and the coefficients.
///
/// Convenience: the parts `apart` returns and `pack` takes.
pub struct Apart {
    pub(super) header: Header,
    pub(super) coefs: Vec<Vec<Coefs>>,
    head: Vec<u8>,
    places: Vec<u8>,
}

/// Take `content` apart. With `proof` every scan its coefficients give is
/// compared with the one that was read.
pub(super) fn apart(content: &[u8], proof: bool) -> Result<Apart, CodecError> {
    if content.get(..2) != Some(&[0xFF, 0xD8]) {
        return Err(malformed("no SOI"));
    }
    let mut header = Header::default();
    let mut coefs: Vec<Vec<Coefs>> = Vec::new();
    let mut head = content[..2].to_vec();
    let mut places: Vec<u8> = Vec::new();
    let (mut pos, mut scans, mut visits) = (2, 0, 0);
    loop {
        let from = pos;
        let scan = header.next(content, &mut pos)?;
        head.extend_from_slice(&content[from..pos]);
        let Some(scan) = scan else { break };
        scans += 1;
        if scans > MAX_SCANS {
            return Err(malformed("too many scans"));
        }
        if coefs.is_empty() {
            coefs = header.frame()?.room(content.len())?;
        }
        header.visit(&scan, &mut visits)?;
        let mut bits = BitReader::new(content, pos);
        let cuts = read(&header, &scan, &mut bits, &mut coefs)?;
        let data = &content[pos..bits.pos];
        // The scan its coefficients give must be this one.
        let gives = |cuts: Option<&[u32]>| {
            let mut writer = BitWriter::new(Vec::with_capacity(data.len()), data.len());
            write(&header, &scan, &coefs, &mut writer, cuts).is_ok() && writer.out == data
        };
        let own = proof && !gives(None);
        if own && !gives(Some(&cuts)) {
            return Err(malformed("a scan another writer wrote"));
        }
        let mut put = |n: u32| places.extend_from_slice(&n.to_le_bytes());
        if own {
            put(cuts.len() as u32 + 1);
            let mut before = 0;
            for c in cuts {
                put(c - before);
                before = c;
            }
        } else {
            put(0);
        }
        pos = bits.pos;
    }
    if scans == 0 || places.len() > content.len() + MORE_PLACES {
        return Err(malformed("no scan, or one of too many places"));
    }
    head.extend_from_slice(&content[pos..]);
    Ok(Apart {
        header,
        coefs,
        head,
        places,
    })
}

/// Put the payload that begins with `start` together: the lengths, the head
/// and the places in one frame, and the coded coefficients.
pub(super) fn pack(start: &[u8], mut file: Apart, coded: &[u8]) -> Result<Vec<u8>, CodecError> {
    let lens = (file.head.len(), file.places.len());
    file.head.append(&mut file.places);
    let frame = crate::zstd_encode(&file.head, crate::STORE_LEVEL, false)?;
    let mut out = start.to_vec();
    for n in [lens.0, lens.1, frame.len()] {
        let n = u32::try_from(n).map_err(|_| malformed("length"))?;
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(&frame);
    out.extend_from_slice(coded);
    Ok(out)
}

pub(super) fn encode(content: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut file = apart(content, true)?;
    let mut coder = RangeEncoder::new();
    code(&mut coder, &file.header, &mut file.coefs)?;
    pack(&[TAG, VERSION], file, &coder.finish())
}

fn word(b: &[u8], at: usize) -> Result<usize, CodecError> {
    let b = crate::span(b, at, 4).and_then(|b| b.try_into().ok());
    b.map(|b| u32::from_le_bytes(b) as usize)
        .ok_or_else(|| malformed("truncated header"))
}

/// Read what [`pack`] put behind the start of a payload: the file, its
/// coefficients still nothing, and what codes them.
pub(super) fn unpack(rest: &[u8], want: usize) -> Result<(Apart, &[u8]), CodecError> {
    let (head_len, places_len, frame_len) = (word(rest, 0)?, word(rest, 4)?, word(rest, 8)?);
    if head_len > want || places_len > want.saturating_add(MORE_PLACES) {
        return Err(malformed("the head is longer than the content"));
    }
    let (frame, stream) = rest
        .get(12..)
        .unwrap_or_default()
        .split_at_checked(frame_len)
        .ok_or_else(|| malformed("truncated head frame"))?;
    let both = super::after(head_len, places_len)?;
    let mut head = crate::decode(crate::ZSTD, frame, both as u64)?;
    let places = head.split_off(head_len);
    if head.get(..2) != Some(&[0xFF, 0xD8]) {
        return Err(malformed("no SOI"));
    }
    // Once for the frame and the quantisation tables, which the
    // coefficients need; [`together`] reads the scans again.
    let mut header = Header::default();
    let (mut pos, mut scans, mut visits) = (2, 0, 0);
    while let Some(scan) = header.next(&head, &mut pos)? {
        scans += 1;
        header.visit(&scan, &mut visits)?;
        if scans > MAX_SCANS {
            return Err(malformed("too many scans"));
        }
    }
    let coefs = header.frame()?.room(want)?;
    let file = Apart {
        header,
        coefs,
        head,
        places,
    };
    Ok((file, stream))
}

/// The file of `want` bytes again.
pub(super) fn together(file: &Apart, want: usize) -> Result<Vec<u8>, CodecError> {
    let (head, places) = (&file.head, &file.places);
    let mut header = Header::default();
    let mut writer = BitWriter::new(Vec::with_capacity(want.min(1 << 24)), want);
    let (mut from, mut pos, mut place) = (0, 2, 0);
    loop {
        let scan = header.next(head, &mut pos)?;
        writer.out.extend_from_slice(&head[from..pos]);
        from = pos;
        let Some(scan) = scan else { break };
        let count = word(places, place)?;
        place += 4;
        let mut cuts = Vec::new();
        for _ in 1..count {
            let step = word(places, place)? as u32;
            cuts.push(cuts.last().map_or(step, |b: &u32| b.saturating_add(step)));
            place += 4;
        }
        write(
            &header,
            &scan,
            &file.coefs,
            &mut writer,
            (count > 0).then_some(&cuts),
        )?;
    }
    let mut out = writer.out;
    out.extend_from_slice(&head[from..]);
    if out.len() != want || place != places.len() {
        return Err(CodecError::TooShort {
            want: want as u64,
            got: out.len() as u64,
        });
    }
    Ok(out)
}

/// Decode a payload of this version to a file of `want` bytes.
pub(super) fn decode(payload: &[u8], want: usize) -> Result<Vec<u8>, CodecError> {
    let (mut file, stream) = unpack(&payload[2..], want)?;
    let mut coder = RangeDecoder::new(stream)?;
    code(&mut coder, &file.header, &mut file.coefs)?;
    if coder.consumed() != stream.len() {
        return Err(malformed("bytes after the coefficient stream"));
    }
    together(&file, want)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jpeg::{decode, encode, encode_once};

    const COLOUR: &[u8] = include_bytes!("data/colour.jpg");
    /// One component, with restarts.
    const GREY: &[u8] = include_bytes!("data/grey.jpg");
    /// Sequential, a scan for each component.
    const PLANES: &[u8] = include_bytes!("data/planes.jpg");

    fn there_and_back(jpeg: &[u8]) -> usize {
        let payload = encode_once(jpeg).unwrap();
        assert_eq!(payload[..2], [TAG, VERSION]);
        assert!(decode(&payload, jpeg.len() as u64).unwrap() == jpeg);
        assert!(encode(jpeg).unwrap() == payload);
        payload.len()
    }

    #[test]
    fn files_of_several_scans_come_back_and_are_smaller() {
        for jpeg in [COLOUR, GREY, PLANES] {
            assert!(there_and_back(jpeg) * 10 < jpeg.len() * 9);
        }
        // What stands behind the image stays.
        there_and_back(&[COLOUR, b"more", PLANES].concat());
    }

    #[test]
    fn the_payloads_are_pinned() {
        use sha2::Digest;
        for (jpeg, len, sum) in [
            (COLOUR, 1973, "7bbf54d9d29dc820"),
            (GREY, 1460, "afa75bb87fde8bd2"),
            (PLANES, 2055, "0926b612ce1c9290"),
        ] {
            let payload = encode_once(jpeg).unwrap();
            let digest = sha2::Sha256::digest(&payload);
            let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!((payload.len(), hex.as_str()), (len, sum));
        }
    }

    /// `jpeg` as a writer sends it that ends its runs after every third
    /// block, where it can.
    fn with_short_runs(jpeg: &[u8]) -> Vec<u8> {
        let (mut header, mut pos) = (Header::default(), 2);
        let (mut out, mut coefs) = (jpeg[..2].to_vec(), Vec::new());
        loop {
            let from = pos;
            let scan = header.next(jpeg, &mut pos).unwrap();
            out.extend_from_slice(&jpeg[from..pos]);
            let Some(scan) = scan else { break };
            if coefs.is_empty() {
                coefs = header.frame().unwrap().room(jpeg.len()).unwrap();
            }
            let mut bits = BitReader::new(jpeg, pos);
            read(&header, &scan, &mut bits, &mut coefs).unwrap();
            let cuts: Vec<u32> = (0..4_000).filter(|b| b % 3 == 2).collect();
            let mut writer = BitWriter::new(Vec::new(), usize::MAX);
            if write(&header, &scan, &coefs, &mut writer, Some(&cuts)).is_ok() {
                out.extend_from_slice(&writer.out);
            } else {
                out.extend_from_slice(&jpeg[pos..bits.pos]);
            }
            pos = bits.pos;
        }
        out.extend_from_slice(&jpeg[pos..]);
        out
    }

    #[test]
    fn runs_that_end_elsewhere_are_told() {
        let other = with_short_runs(COLOUR);
        assert!(other != COLOUR);
        there_and_back(&other);
    }

    #[test]
    fn hurt_files_and_payloads_are_refused_or_kept() {
        let rounds: usize = std::env::var("HOSTILE_ROUNDS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(60);
        let mut x = 0x2545_F491_u64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for round in 0..rounds {
            let jpeg = [COLOUR, GREY, PLANES][round % 3];
            let mut hurt = jpeg.to_vec();
            for _ in 0..1 + next(3) {
                let at = next(hurt.len());
                hurt[at] ^= 1 << next(8);
            }
            if round % 5 == 0 {
                hurt.truncate(next(jpeg.len()));
            }
            if let Ok(payload) = encode(&hurt) {
                assert!(decode(&payload, hurt.len() as u64).unwrap() == hurt);
            }
            let mut payload = encode_once(jpeg).unwrap();
            for _ in 0..1 + next(3) {
                let at = next(payload.len());
                payload[at] ^= 1 << next(8);
            }
            if let Ok(back) = decode(&payload, jpeg.len() as u64) {
                assert_eq!(back.len(), jpeg.len());
            }
        }
    }
}
