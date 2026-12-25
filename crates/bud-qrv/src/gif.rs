//! A QR video as one GIF: two colours, no loss, and every phone plays it.

use crate::qr::Symbol;

/// Light modules around a symbol.
const QUIET: usize = 4;

/// Codes of the LZW stream, lowest bit first, in blocks of at most 255.
struct Codes<'a> {
    out: &'a mut Vec<u8>,
    block: Vec<u8>,
    held: u32,
    bits: u32,
}

impl Codes<'_> {
    fn put(&mut self, code: u32, width: u32) {
        self.held |= code << self.bits;
        self.bits += width;
        while self.bits >= 8 {
            self.byte();
        }
    }

    fn byte(&mut self) {
        self.block.push((self.held & 255) as u8);
        self.held >>= 8;
        self.bits = self.bits.saturating_sub(8);
        if self.block.len() == 255 {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.block.is_empty() {
            self.out.push(self.block.len() as u8);
            self.out.append(&mut self.block);
        }
    }
}

const CLEAR: u32 = 4;
const END: u32 = 5;

/// LZW over two colours: a string's successors are two table cells.
fn squeeze(pixels: impl Iterator<Item = u8>, out: &mut Vec<u8>) {
    out.push(2);
    let mut codes = Codes {
        out,
        block: Vec::with_capacity(255),
        held: 0,
        bits: 0,
    };
    let mut next = vec![[0u16; 2]; 4096];
    let (mut free, mut width) = (6u32, 3u32);
    codes.put(CLEAR, width);
    let mut string: Option<u32> = None;
    for p in pixels {
        let p = u32::from(p & 1);
        let Some(s) = string else {
            string = Some(p);
            continue;
        };
        let after = next[s as usize][p as usize];
        if after > 0 {
            string = Some(u32::from(after));
            continue;
        }
        codes.put(s, width);
        if free == 4096 {
            codes.put(CLEAR, width);
            next.iter_mut().for_each(|n| *n = [0; 2]);
            free = 6;
            width = 3;
        } else {
            next[s as usize][p as usize] = free as u16;
            if free == 1 << width {
                width += 1;
            }
            free += 1;
        }
        string = Some(p);
    }
    if let Some(s) = string {
        codes.put(s, width);
    }
    codes.put(END, width);
    while codes.bits > 0 {
        codes.byte();
    }
    codes.flush();
    out.push(0);
}

/// Write `symbols` as a looping GIF, `scale` pixels a module, each shown for
/// `hundredths` of a second and the first four times as long. The first
/// picture is painted whole; a later one paints only the part that changes.
#[must_use]
pub fn write(symbols: &[Symbol], scale: usize, hundredths: u16) -> Vec<u8> {
    let scale = scale.clamp(1, 32);
    let side = symbols.iter().map(|s| s.side).max().unwrap_or(21) + 2 * QUIET;
    let px = |modules: usize| ((modules * scale).min(65_535) as u16).to_le_bytes();
    let mut out = b"GIF89a".to_vec();
    out.extend(px(side));
    out.extend(px(side));
    out.extend([0x80, 0, 0, 255, 255, 255, 0, 0, 0]);
    out.extend_from_slice(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00");
    let mut before = side;
    for (i, s) in symbols.iter().enumerate() {
        let time = if i == 0 {
            hundredths.saturating_mul(4)
        } else {
            hundredths
        };
        // This symbol, and what a larger one before it left around it.
        let part = s.side.max(before);
        before = s.side;
        let corner = (side - part) / 2;
        out.extend([0x21, 0xF9, 4, 4]);
        out.extend_from_slice(&time.to_le_bytes());
        out.extend([0, 0, 0x2C]);
        for v in [corner, corner, part, part] {
            out.extend(px(v));
        }
        out.push(0);
        let edge = (part - s.side) / 2;
        let at = |v: usize| v.checked_sub(edge).filter(|&v| v < s.side);
        let pixels = (0..part * scale).flat_map(|y| {
            let row = at(y / scale);
            (0..part * scale).map(move |x| match (row, at(x / scale)) {
                (Some(r), Some(c)) => s.modules[r * s.side + c],
                _ => 0,
            })
        });
        squeeze(pixels, &mut out);
    }
    out.push(0x3B);
    out
}

/// A picture in grey, 0 black.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Pixels in a row.
    pub width: usize,
    /// Rows.
    pub height: usize,
    /// The pixels, row by row.
    pub grey: Vec<u8>,
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*b.get(at)?) | usize::from(*b.get(at + 1)?) << 8)
}

fn palette(b: &[u8], at: usize, bits: u8) -> Option<Vec<u8>> {
    let n = 2usize << bits;
    let rgb = b.get(at..at + 3 * n)?;
    Some(
        rgb.as_chunks::<3>()
            .0
            .iter()
            .map(|c| ((u32::from(c[0]) * 2 + u32::from(c[1]) * 5 + u32::from(c[2])) / 8) as u8)
            .collect(),
    )
}

/// Undo LZW. At most `room` pixels come out.
fn expand(codes: &[u8], first: u8, room: usize) -> Option<Vec<u8>> {
    if !(2..=8).contains(&first) {
        return None;
    }
    let clear = 1usize << first;
    let mut prefix = vec![0u16; 4096];
    let mut last = vec![0u8; 4096];
    let mut len = vec![0u16; 4096];
    for i in 0..clear {
        last[i] = i as u8;
        len[i] = 1;
    }
    let mut out = Vec::with_capacity(room);
    let (mut free, mut width) = (clear + 2, u32::from(first) + 1);
    let mut before: Option<usize> = None;
    let (mut held, mut bits) = (0u32, 0u32);
    let mut input = codes.iter();
    while out.len() < room {
        while bits < width {
            held |= u32::from(*input.next()?) << bits;
            bits += 8;
        }
        let code = (held & ((1 << width) - 1)) as usize;
        held >>= width;
        bits -= width;
        if code == clear {
            free = clear + 2;
            width = u32::from(first) + 1;
            before = None;
            continue;
        }
        if code == clear + 1 {
            break;
        }
        let string = if code < free { code } else { before? };
        if code > free || (code >= clear && code < clear + 2) {
            return None;
        }
        let n = usize::from(len[string]);
        let from = out.len();
        out.resize(from + n, 0);
        let mut s = string;
        for slot in out[from..].iter_mut().rev() {
            *slot = last[s];
            s = usize::from(prefix[s]);
        }
        let head = out[from];
        if code == free {
            out.push(head);
        }
        if let Some(b) = before {
            if free < 4096 {
                prefix[free] = b as u16;
                last[free] = head;
                len[free] = len[b].saturating_add(1);
                free += 1;
                if free == 1 << width && width < 12 {
                    width += 1;
                }
            }
        }
        before = Some(code);
    }
    out.truncate(room);
    Some(out)
}

/// The pictures of a GIF, in order. `None` when it does not read.
#[must_use]
pub fn read(gif: &[u8]) -> Option<Vec<Picture>> {
    if !gif.starts_with(b"GIF8") {
        return None;
    }
    let (width, height) = (u16_at(gif, 6)?, u16_at(gif, 8)?);
    if width == 0 || height == 0 || width * height > 1 << 26 {
        return None;
    }
    let packed = *gif.get(10)?;
    let mut at = 13;
    let mut common = vec![255u8, 0];
    if packed & 128 != 0 {
        common = palette(gif, at, packed & 7)?;
        at += 6usize << (packed & 7);
    }
    let mut canvas = vec![255u8; width * height];
    let mut out = Vec::new();
    let mut clear_index = None;
    loop {
        match *gif.get(at)? {
            0x3B => return Some(out),
            0x21 => {
                if *gif.get(at + 1)? == 0xF9 {
                    let flags = *gif.get(at + 3)?;
                    clear_index = (flags & 1 != 0).then_some(*gif.get(at + 6)?);
                }
                at += 2;
                while *gif.get(at)? > 0 {
                    at += 1 + usize::from(*gif.get(at)?);
                }
                at += 1;
            }
            0x2C => {
                let (x, y) = (u16_at(gif, at + 1)?, u16_at(gif, at + 3)?);
                let (w, h) = (u16_at(gif, at + 5)?, u16_at(gif, at + 7)?);
                let flags = *gif.get(at + 9)?;
                at += 10;
                if x + w > width || y + h > height || flags & 64 != 0 {
                    return None;
                }
                let mut colours = common.clone();
                if flags & 128 != 0 {
                    colours = palette(gif, at, flags & 7)?;
                    at += 6usize << (flags & 7);
                }
                let first = *gif.get(at)?;
                at += 1;
                let mut codes = Vec::new();
                while *gif.get(at)? > 0 {
                    let n = usize::from(*gif.get(at)?);
                    codes.extend_from_slice(gif.get(at + 1..at + 1 + n)?);
                    at += 1 + n;
                }
                at += 1;
                let pixels = expand(&codes, first, w * h)?;
                for (r, row) in pixels.chunks(w.max(1)).enumerate() {
                    let from = (y + r) * width + x;
                    for (slot, &p) in canvas[from..from + row.len()].iter_mut().zip(row) {
                        if Some(p) != clear_index {
                            *slot = colours.get(usize::from(p)).copied().unwrap_or(255);
                        }
                    }
                }
                clear_index = None;
                out.push(Picture {
                    width,
                    height,
                    grey: canvas.clone(),
                });
                if out.len() > 1 << 20 {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// The longest unbroken run of some pixels on every line of a part of a
/// picture.
struct Runs {
    corner: [usize; 2],
    columns: Vec<u32>,
    rows: Vec<u32>,
}

impl Runs {
    /// Count the pixels `wanted` picks inside `area`: left, top, right and
    /// bottom, ends included.
    fn of(p: &Picture, area: [usize; 4], wanted: impl Fn(u8) -> bool) -> Option<Self> {
        let [left, top, right, bottom] = area;
        let width = (right + 1).checked_sub(left)?;
        let (mut down, mut columns) = (vec![0u32; width], vec![0u32; width]);
        let mut rows = Vec::new();
        for y in top..=bottom {
            let row = p.grey.get(y * p.width + left..=y * p.width + right)?;
            for ((&g, d), c) in row.iter().zip(&mut down).zip(&mut columns) {
                *d = if wanted(g) { *d + 1 } else { 0 };
                *c = (*c).max(*d);
            }
            let (mut run, mut longest) = (0, 0);
            for &g in row {
                run = if wanted(g) { run + 1 } else { 0 };
                longest = longest.max(run);
            }
            rows.push(longest);
        }
        Some(Self {
            corner: [left, top],
            columns,
            rows,
        })
    }

    /// The box from the first to the last line with a run of `least`.
    fn around(&self, least: u32) -> Option<[usize; 4]> {
        let first = |v: &[u32]| v.iter().position(|&n| n >= least);
        let last = |v: &[u32]| v.iter().rposition(|&n| n >= least);
        let [left, top] = self.corner;
        Some([
            left + first(&self.columns)?,
            top + first(&self.rows)?,
            left + last(&self.columns)?,
            top + last(&self.rows)?,
        ])
    }
}

/// The grey at a point, from the four pixels around it. A coordinate is a
/// numerator and its denominator, in pixels from the picture's edge.
fn grey_at(p: &Picture, x: [usize; 2], y: [usize; 2]) -> u32 {
    let ends = |v: [usize; 2], size: usize| {
        let v256 = (v[0] as u64 * 256 / v[1] as u64).saturating_sub(128) as usize;
        let low = (v256 / 256).min(size - 1);
        (low, (low + 1).min(size - 1), (v256 % 256) as u32)
    };
    let (x0, x1, fx) = ends(x, p.width);
    let (y0, y1, fy) = ends(y, p.height);
    let g = |x: usize, y: usize| u32::from(p.grey[y * p.width + x]);
    let above = g(x0, y0) * (256 - fx) + g(x1, y0) * fx;
    let below = g(x0, y1) * (256 - fx) + g(x1, y1) * fx;
    (above * (256 - fy) + below * fy) >> 16
}

/// Whether the module at a row and a column is dark, when a symbol of `side`
/// modules fills the box.
fn dark(p: &Picture, area: [usize; 4], side: usize, r: usize, c: usize) -> bool {
    let [left, top, right, bottom] = area;
    let (w, h) = (right + 1 - left, bottom + 1 - top);
    let x = [2 * side * left + (2 * c + 1) * w, 2 * side];
    let y = [2 * side * top + (2 * r + 1) * h, 2 * side];
    grey_at(p, x, y) < 128
}

/// The size of the symbol that fills the box, and how well it fits there, of
/// a thousand. The timing patterns, dark on every even module, beat in step
/// with the right size alone.
fn symbol_size(p: &Picture, area: [usize; 4]) -> (usize, usize) {
    let [left, top, right, bottom] = area;
    let (w, h) = (right + 1 - left, bottom + 1 - top);
    // The top row of a finder pattern is a dark run of seven modules. A scaled
    // picture is soft at its edge, so the longest run near the top counts.
    let run = (top..=(top + h / 60 + 1).min(bottom))
        .map(|y| {
            let row = &p.grey[y * p.width + left..=y * p.width + right];
            let start = row.iter().take(3).take_while(|&&g| g >= 128).count();
            row[start..].iter().take_while(|&&g| g < 128).count()
        })
        .max()
        .unwrap_or(0)
        .max(1);
    let guess = (w * 7 + run / 2) / run;
    let share = |side: usize| {
        let held = (8..side - 8)
            .map(|i| {
                let even = i.is_multiple_of(2);
                usize::from(dark(p, area, side, 6, i) == even)
                    + usize::from(dark(p, area, side, i, 6) == even)
            })
            .sum::<usize>();
        held * 500 / (side - 16)
    };
    let sides = || (21..=177usize).step_by(4).filter(|&s| s <= w && s <= h);
    // A few pixels in the run are a size up or down; a hurt run says nothing.
    let near = sides().filter(|s| s.abs_diff(guess) * 5 <= guess);
    let best = near.map(|s| (share(s), s)).max().unwrap_or((0, 0));
    if best.0 >= SURE {
        return best;
    }
    sides().map(|s| (share(s), s)).max().unwrap_or(best)
}

/// The least a symbol's timing patterns have to fit, of a thousand.
const SURE: usize = 800;

/// Read the modules of the upright symbol a picture shows, each from its
/// middle. A player may put black bars around the picture, so the symbol is
/// looked for on its light part. The three finder patterns bound the symbol
/// with dark runs of seven modules; a recoded picture may keep a speck of the
/// one before beside them, so shorter and longer runs are tried in turn and
/// the box the symbol fits best counts.
#[must_use]
pub fn sample(p: &Picture) -> Option<Symbol> {
    let (last_x, last_y) = (p.width.checked_sub(1)?, p.height.checked_sub(1)?);
    let light = Runs::of(p, [0, 0, last_x, last_y], |g| g >= 128)?;
    let [l, t, r, b] = light.around((light.rows.iter().max()? / 2).max(1))?;
    // Where a bar meets the light part the pixels are neither: step inside.
    let soft = 2 + p.width.max(p.height) / 400;
    let inner = [
        if l > 0 { l + soft } else { 0 },
        if t > 0 { t + soft } else { 0 },
        if r < last_x { r.checked_sub(soft)? } else { r },
        if b < last_y { b.checked_sub(soft)? } else { b },
    ];
    if inner[0] > inner[2] || inner[1] > inner[3] {
        return None;
    }
    let dark_runs = Runs::of(p, inner, |g| g < 128)?;
    let (mut best, mut last) = ((0, 0, inner), None);
    for least in (0..11).map(|k| 1 << k) {
        let Some(area) = dark_runs.around(least) else {
            break;
        };
        if last.replace(area) == Some(area) {
            continue;
        }
        let (share, side) = symbol_size(p, area);
        if share > best.0 {
            best = (share, side, area);
        }
        if share > 980 {
            break;
        }
    }
    let (share, side, area) = best;
    if share < SURE {
        return None;
    }
    let modules = (0..side * side)
        .map(|i| u8::from(dark(p, area, side, i / side, i % side)))
        .collect();
    Some(Symbol { side, modules })
}
