//! The pixels of a GIF picture, out of their LZW code and back into it.
//!
//! LZW learns the strings of a row and knows nothing of the row above, so
//! the machine reads the pixels themselves. The codes follow from them: the
//! longest known string, then the next. What no pixel tells, where the
//! writer emptied its table, where it took a shorter string and how it closed
//! the picture, travels beside them.

use crate::video::{put_varint, take_varint};

/// Codes are at most twelve bits long.
const CODES: usize = 4096;
/// The most pixels one picture may hold.
const MOST: usize = 1 << 28;

/// How a writer packed a picture, apart from its pixels.
#[derive(Debug, Default, PartialEq, Eq)]
struct Notes {
    /// Bits of a pixel.
    first: u8,
    /// The table is emptied before the first code.
    opens: bool,
    /// The last code says that the picture ends.
    ends: bool,
    /// Codes before every other time the table is emptied.
    runs: Vec<u64>,
    /// Where the writer took a shorter string than it knew: codes since the
    /// last such place, and its length.
    cuts: Vec<(u64, u64)>,
    /// The blocks the codes lie in, where they are not the longest.
    blocks: Vec<u8>,
    /// Bytes after the last code.
    rest: Vec<u8>,
}

impl Notes {
    fn write(&self) -> Vec<u8> {
        let flag = |on: bool, bit: u8| u8::from(on) << bit;
        let mut out = vec![
            (self.first - 1)
                | flag(!self.cuts.is_empty(), 3)
                | flag(self.opens, 4)
                | flag(self.ends, 5)
                | flag(!self.blocks.is_empty(), 6)
                | flag(!self.rest.is_empty(), 7),
        ];
        put_varint(&mut out, self.runs.len() as u64);
        // Most writers empty the table whenever it is full.
        let mut before = Self::full(self.first);
        for &n in &self.runs {
            let step = n.wrapping_sub(before) as i64;
            put_varint(&mut out, (step << 1 ^ step >> 63) as u64);
            before = n;
        }
        if !self.cuts.is_empty() {
            put_varint(&mut out, self.cuts.len() as u64);
            for &(codes, len) in &self.cuts {
                put_varint(&mut out, codes);
                put_varint(&mut out, len);
            }
        }
        for bytes in [&self.blocks, &self.rest] {
            if !bytes.is_empty() {
                put_varint(&mut out, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
        }
        out
    }

    fn read(mut rest: &[u8]) -> Option<Self> {
        let (&head, tail) = rest.split_first()?;
        rest = tail;
        let first = (head & 7) + 1;
        if first < 2 {
            return None;
        }
        let count = take_varint(&mut rest).filter(|&n| n <= rest.len() as u64)?;
        let mut runs = Vec::new();
        let mut before = Self::full(first);
        for _ in 0..count {
            let step = take_varint(&mut rest)?;
            before = before.wrapping_add((step >> 1) ^ (step & 1).wrapping_neg());
            runs.push(before);
        }
        let mut cuts = Vec::new();
        if head & 8 != 0 {
            for _ in 0..take_varint(&mut rest).filter(|&n| n <= rest.len() as u64)? {
                cuts.push((take_varint(&mut rest)?, take_varint(&mut rest)?));
            }
        }
        let mut bytes = |on: bool| {
            if !on {
                return Some(Vec::new());
            }
            let n = usize::try_from(take_varint(&mut rest)?).ok()?;
            let (some, tail) = rest.split_at_checked(n)?;
            rest = tail;
            Some(some.to_vec())
        };
        let (blocks, more) = (bytes(head & 64 != 0)?, bytes(head & 128 != 0)?);
        rest.is_empty().then_some(Self {
            first,
            opens: head & 16 != 0,
            ends: head & 32 != 0,
            runs,
            cuts,
            blocks,
            rest: more,
        })
    }

    /// Codes that fill the table.
    const fn full(first: u8) -> u64 {
        CODES as u64 - (1 << first) - 1
    }
}

/// The table as both sides know it after so many codes: the next free code
/// and how many bits a code has.
#[derive(Clone, Copy)]
struct Table {
    clear: usize,
    free: usize,
    width: u32,
    /// Codes since the table was empty.
    codes: u64,
}

impl Table {
    const fn new(first: u8) -> Self {
        Self {
            clear: 1 << first,
            free: (1 << first) + 2,
            width: first as u32 + 1,
            codes: 0,
        }
    }

    /// One more code was read.
    const fn step(&mut self) {
        if self.codes > 0 && self.free < CODES {
            self.free += 1;
            if self.free == 1 << self.width && self.width < 12 {
                self.width += 1;
            }
        }
        self.codes += 1;
    }
}

/// Open the picture whose LZW block, from the bits of a pixel to the empty
/// block at the end, is `block`: its pixels, and what they do not tell.
/// `None` when they would not give the block back.
#[must_use]
pub fn open(block: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (&first, mut left) = block.split_first()?;
    if !(2..=8).contains(&first) {
        return None;
    }
    let (mut codes, mut blocks) = (Vec::with_capacity(block.len()), Vec::new());
    while let Some((&n, tail)) = left.split_first() {
        if n == 0 {
            left = tail;
            break;
        }
        let (some, tail) = tail.split_at_checked(usize::from(n))?;
        codes.extend_from_slice(some);
        blocks.push(n);
        left = tail;
    }
    let usual = blocks
        .split_last()
        .is_none_or(|(_, b)| b.iter().all(|&n| n == 255));
    if !left.is_empty() || blocks.is_empty() {
        return None;
    }
    let mut notes = Notes {
        first,
        blocks: if usual { Vec::new() } else { blocks },
        ..Notes::default()
    };
    let (pixels, lens, taken) = expand(&codes, &mut notes)?;
    notes.rest = codes[taken..].to_vec();
    let (back, cuts) = pack(&pixels, &notes, Some(&lens))?;
    notes.cuts = cuts;
    (back == block).then(|| (pixels, notes.write()))
}

/// The pixels of `codes`, how many each code stands for, and how many bytes
/// they took.
fn expand(codes: &[u8], notes: &mut Notes) -> Option<(Vec<u8>, Vec<u32>, usize)> {
    let mut lens = Vec::with_capacity(codes.len());
    let mut table = Table::new(notes.first);
    let clear = table.clear;
    let mut prefix = vec![0u16; CODES];
    let mut last = vec![0u8; CODES];
    let mut len = vec![0u32; CODES];
    for i in 0..clear {
        last[i] = i as u8;
        len[i] = 1;
    }
    let mut out: Vec<u8> = Vec::with_capacity(codes.len() * 2);
    let (mut held, mut bits, mut at) = (0u64, 0u32, 0usize);
    let mut before = 0usize;
    loop {
        while bits < table.width && at < codes.len() {
            held |= u64::from(codes[at]) << bits;
            bits += 8;
            at += 1;
        }
        if bits < table.width {
            break;
        }
        let code = held as usize & ((1 << table.width) - 1);
        held >>= table.width;
        bits -= table.width;
        if code == clear {
            if out.is_empty() && table.codes == 0 && !notes.opens {
                notes.opens = true;
            } else {
                notes.runs.push(table.codes);
            }
            table = Table::new(notes.first);
            continue;
        }
        if code == clear + 1 {
            notes.ends = true;
            break;
        }
        let known = code < clear || (code >= clear + 2 && code < table.free);
        // The code being made: the string before and its own first pixel.
        let made = code == table.free && table.codes > 0 && table.free < CODES;
        if !known && !made {
            return None;
        }
        let mut s = if known { code } else { before };
        let from = out.len();
        let n = len[s] as usize;
        if from + n + 1 > MOST {
            return None;
        }
        out.resize(from + n, 0);
        for slot in out[from..].iter_mut().rev() {
            *slot = last[s];
            s = usize::from(prefix[s]);
        }
        let head = out[from];
        if made {
            out.push(head);
        }
        if table.codes > 0 && table.free < CODES {
            let free = table.free;
            prefix[free] = before as u16;
            last[free] = head;
            len[free] = len[before] + 1;
        }
        lens.push((out.len() - from) as u32);
        table.step();
        before = code;
    }
    // A byte some of whose bits were read is taken.
    Some((out, lens, at - (bits / 8) as usize))
}

struct Bits {
    out: Vec<u8>,
    held: u64,
    count: u32,
}

impl Bits {
    fn put(&mut self, code: usize, width: u32) {
        self.held |= (code as u64) << self.count;
        self.count += width;
        while self.count >= 8 {
            self.out.push(self.held as u8);
            self.held >>= 8;
            self.count -= 8;
        }
    }
}

/// A block, and where its strings are shorter than they could be.
type Block = (Vec<u8>, Vec<(u64, u64)>);

/// Slots of the string table: a string is its longest known part and one
/// pixel more.
const SLOTS: usize = 1 << 14;

/// Pack `pixels` again as `told` says. `None` when it says nothing sound.
#[must_use]
pub fn close(pixels: &[u8], told: &[u8]) -> Option<Vec<u8>> {
    pack(pixels, &Notes::read(told)?, None).map(|p| p.0)
}

/// The block of `pixels`. With `lens`, the lengths of the writer's strings,
/// the places where they are shorter than they could be are found too.
fn pack(pixels: &[u8], notes: &Notes, lens: Option<&[u32]>) -> Option<Block> {
    let mut table = Table::new(notes.first);
    let clear = table.clear;
    if pixels.iter().any(|&p| usize::from(p) >= clear) {
        return None;
    }
    let mut bits = Bits {
        out: Vec::with_capacity(pixels.len() / 2),
        held: 0,
        count: 0,
    };
    if notes.opens {
        bits.put(clear, table.width);
    }
    // A slot holds the string (twenty bits, one more than its number) and
    // its code.
    let mut strings = vec![0u32; SLOTS];
    let mut runs = notes.runs.iter().peekable();
    let (mut cuts, mut next) = (Vec::new(), notes.cuts.iter());
    let mut cut = next.next().copied();
    // Pixels packed, codes since the last cut, codes in all.
    let (mut at, mut since, mut all) = (0, 0, 0);
    loop {
        while runs.peek().is_some_and(|&&n| n == table.codes) {
            runs.next();
            bits.put(clear, table.width);
            table = Table::new(notes.first);
            strings.fill(0);
        }
        let Some(&p) = pixels.get(at) else { break };
        let mut code = usize::from(p);
        let from = at;
        at += 1;
        let stop = match (lens, cut) {
            (Some(lens), _) => *lens.get(all)? as usize,
            (None, Some((codes, len))) if codes == since => {
                cut = next.next().copied();
                since = 0;
                usize::try_from(len).ok()?
            }
            _ => usize::MAX,
        };
        while let Some(&p) = pixels.get(at) {
            let key = (code << 8 | usize::from(p)) as u32 + 1;
            let mut slot = (key.wrapping_mul(0x9E37_79B1) >> 18) as usize;
            while strings[slot] != 0 && strings[slot] >> 12 != key {
                slot = (slot + 1) & (SLOTS - 1);
            }
            let ends = at - from >= stop;
            if ends || strings[slot] == 0 {
                if strings[slot] != 0 && lens.is_some() {
                    cuts.push((since, stop as u64));
                    since = 0;
                }
                // One code ahead of a reader, who learns the string from
                // the next.
                let made = clear + 2 + table.codes as usize;
                if made < CODES {
                    strings[slot] = key << 12 | made as u32;
                }
                break;
            }
            code = (strings[slot] & 4095) as usize;
            at += 1;
        }
        since += 1;
        all += 1;
        bits.put(code, table.width);
        table.step();
    }
    if runs.next().is_some() || cut.is_some() {
        return None;
    }
    if notes.ends {
        bits.put(clear + 1, table.width);
    }
    if bits.count > 0 {
        bits.put(0, 8 - bits.count);
    }
    bits.out.extend_from_slice(&notes.rest);
    let mut out = Vec::with_capacity(bits.out.len() + bits.out.len() / 255 + 3);
    out.push(notes.first);
    let mut rest = &bits.out[..];
    let mut put = |rest: &mut &[u8], n: usize| {
        let (some, tail) = rest.split_at_checked(n)?;
        out.push(n as u8);
        out.extend_from_slice(some);
        *rest = tail;
        Some(())
    };
    for &n in &notes.blocks {
        put(&mut rest, usize::from(n))?;
    }
    while !rest.is_empty() {
        let n = rest.len().min(255);
        put(&mut rest, n)?;
    }
    out.push(0);
    Some((out, cuts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixels(n: usize, colours: u32) -> Vec<u8> {
        let mut x = 7u32;
        (0..n)
            .map(|i| {
                x = x.wrapping_mul(0x0003_43FD).wrapping_add(0x0026_9EC3);
                ((i as u32 / 50 + (x >> 16) % 3) % colours) as u8
            })
            .collect()
    }

    #[test]
    fn pictures_open_and_close_whatever_the_writer_does() {
        let some = pixels(90_000, 200);
        for (runs, cuts, blocks, rest) in [
            (vec![], vec![], vec![], vec![]),
            (
                vec![3839, 3839, 100],
                vec![(900, 1), (1, 1), (70, 2)],
                vec![],
                vec![0],
            ),
            (vec![5000, 0, 1], vec![], vec![255, 9, 200], vec![]),
        ] {
            for (opens, ends) in [(true, true), (false, true), (true, false)] {
                let notes = Notes {
                    first: 8,
                    opens,
                    ends,
                    runs: runs.clone(),
                    cuts: cuts.clone(),
                    blocks: blocks.clone(),
                    rest: if ends { rest.clone() } else { Vec::new() },
                };
                let block = close(&some, &notes.write()).unwrap();
                let (back, told) = open(&block).unwrap();
                assert!(back == some);
                assert!(close(&back, &told).unwrap() == block);
            }
        }
        let two = pixels(5_000, 4);
        let notes = Notes {
            first: 2,
            opens: true,
            ends: true,
            ..Notes::default()
        };
        assert!(open(&close(&two, &notes.write()).unwrap()).unwrap().0 == two);
    }

    #[test]
    fn hurt_blocks_are_refused_or_come_back() {
        let notes = Notes {
            first: 8,
            opens: true,
            ends: true,
            ..Notes::default()
        };
        let block = close(&pixels(9_000, 250), &notes.write()).unwrap();
        for at in 0..block.len() {
            let mut hurt = block.clone();
            hurt[at] ^= 1 << (at % 8);
            if let Some((back, told)) = open(&hurt) {
                assert!(close(&back, &told).unwrap() == hurt);
            }
            let _ = open(&block[..at]);
            let _ = close(&block, &hurt[at..]);
        }
    }
}
