//! Bytes that travel as letters.
//!
//! A page, a drawing or the data of a token carries a picture inside its own
//! text: `data:image/png;base64,iVBOR…`, six bits to a letter. No machine
//! sees a picture there. So the letters are read, the video shows the bytes
//! they stand for, and whatever those hold is opened as if it stood alone.
//! How the letters were written goes with them, and they come back as they
//! were.

use crate::video::{put_varint, take_varint};

/// How letters were written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Way {
    /// `-` and `_` stand for the last two of the 64, not `+` and `/`.
    pub url: bool,
    /// `=` fills the last four up.
    pub filled: bool,
    /// `/` is written `\/`, as some writers of JSON do.
    pub escaped: bool,
    /// Letters in a line; 0 where they stand in one.
    pub line: usize,
    /// A line ends with a carriage return as well.
    pub wide: bool,
}

/// The fewest letters worth reading: behind their announcement, and alone.
const LEAST_TOLD: usize = 64;
const LEAST: usize = 128;
/// The shortest line letters are broken into.
const LEAST_LINE: usize = 60;

const PLAIN: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// What every letter stands for; 64 and more: nothing.
const VALUE: [u8; 256] = {
    let mut t = [255u8; 256];
    let mut i = 0;
    while i < 64 {
        t[PLAIN[i] as usize] = i as u8;
        i += 1;
    }
    t[b'-' as usize] = 62;
    t[b'_' as usize] = 63;
    t
};

impl Way {
    /// It, as the video holds it.
    pub(crate) fn put(self, out: &mut Vec<u8>) {
        out.push(
            u8::from(self.url)
                | u8::from(self.filled) << 1
                | u8::from(self.escaped) << 2
                | u8::from(self.wide) << 3
                | u8::from(self.line > 0) << 4,
        );
        if self.line > 0 {
            put_varint(out, self.line as u64);
        }
    }

    pub(crate) fn take(b: &mut &[u8]) -> Option<Self> {
        let (&head, rest) = b.split_first().filter(|h| *h.0 < 32)?;
        *b = rest;
        let line = if head & 16 == 0 {
            0
        } else {
            usize::try_from(take_varint(b)?)
                .ok()
                .filter(|l| *l >= LEAST_LINE)?
        };
        Some(Self {
            url: head & 1 != 0,
            filled: head & 2 != 0,
            escaped: head & 4 != 0,
            line,
            wide: head & 8 != 0,
        })
    }
}

/// The bytes that `text` stands for, all of it, and how it was written.
/// `None` where they would not come back the same.
#[must_use]
pub fn read(text: &[u8]) -> Option<(Vec<u8>, Way)> {
    let mut way = Way::default();
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 3);
    let (mut held, mut bits, mut letters, mut line) = (0u32, 0u32, 0usize, 0usize);
    let mut i = 0;
    while let Some(&b) = text.get(i) {
        i += 1;
        match b {
            b'=' => break,
            b'\r' => way.wide = true,
            b'\n' => {
                if way.line == 0 {
                    way.line = line;
                }
                line = 0;
            }
            b'\\' => way.escaped = true,
            _ => {
                let v = VALUE[usize::from(b)];
                if v > 63 {
                    return None;
                }
                way.url |= b == b'-' || b == b'_';
                held = held << 6 | u32::from(v);
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((held >> bits) as u8);
                }
                letters += 1;
                line += 1;
            }
        }
    }
    way.filled = letters % 4 == 0 || text.ends_with(b"=");
    // Every rule at once: they are written again.
    (write(&out, way) == text).then_some((out, way))
}

/// The letters for `bytes`, written `way`.
#[must_use]
pub fn write(bytes: &[u8], way: Way) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() / 3 * 4 + bytes.len() / 48 + 8);
    let mut line = 0;
    let mut put = |v: u32| {
        if way.line > 0 && line == way.line {
            out.extend_from_slice(if way.wide { b"\r\n" } else { b"\n" });
            line = 0;
        }
        line += 1;
        match (v & 63, way.url) {
            (62, true) => out.push(b'-'),
            (63, true) => out.push(b'_'),
            (63, false) if way.escaped => out.extend_from_slice(b"\\/"),
            (v, _) => out.push(PLAIN[v as usize]),
        }
    };
    let (threes, rest) = bytes.as_chunks::<3>();
    for t in threes {
        let v = u32::from(t[0]) << 16 | u32::from(t[1]) << 8 | u32::from(t[2]);
        (0..4).rev().for_each(|k| put(v >> (6 * k)));
    }
    if let [first, second @ ..] = rest {
        let v = u32::from(*first) << 16 | second.first().map_or(0, |b| u32::from(*b) << 8);
        let count = 2 + second.len() as u32;
        (0..count).for_each(|k| put(v >> (18 - 6 * k)));
        if way.filled {
            out.extend_from_slice(&b"=="[second.len()..]);
        }
    }
    out
}

/// Where the letters that start at `at` end, and how many they are.
fn end_of(b: &[u8], at: usize) -> (usize, usize) {
    let is = |i: usize| b.get(i).is_some_and(|b| VALUE[usize::from(*b)] < 64);
    let (mut i, mut letters, mut line, mut first) = (at, 0, 0, 0);
    loop {
        if is(i) {
            i += 1;
        } else if b.get(i..i + 2) == Some(b"\\/") {
            i += 2;
        } else {
            let broken = match b.get(i) {
                Some(b'\n') => 1,
                Some(b'\r') if b.get(i + 1) == Some(&b'\n') => 2,
                _ => 0,
            };
            if broken == 0 || line < LEAST_LINE || (first > 0 && line != first) || !is(i + broken) {
                break;
            }
            first = line;
            line = 0;
            i += broken;
            continue;
        }
        letters += 1;
        line += 1;
    }
    let fill = b[i..].iter().take(2).take_while(|b| **b == b'=').count();
    (i + fill, letters)
}

/// The stretches of letters in `b` that stand for bytes: where each starts,
/// how long it is and what it stands for. `known` says whether bytes are
/// something by their start; what is announced as letters is read anyway,
/// and what reads as text is text.
pub(crate) fn places(b: &[u8], known: impl Fn(&[u8]) -> bool) -> Vec<(usize, usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let Some(step) = b[i..].iter().position(|b| VALUE[usize::from(*b)] < 64) else {
            break;
        };
        i += step;
        // The first letter may be a stroke with its escape before it.
        if b[i] == b'/' && b[..i].ends_with(b"\\") {
            i -= 1;
        }
        let (end, letters) = end_of(b, i);
        let told = i
            .checked_sub(7)
            .is_some_and(|f| b[f..i].eq_ignore_ascii_case(b"base64,"));
        if letters >= if told { LEAST_TOLD } else { LEAST } {
            if let Some((bytes, _)) = read(&b[i..end]) {
                if told || known(&bytes) || readable(&bytes) {
                    out.push((i, end - i, bytes));
                }
            }
        }
        i = end.max(i + 1);
    }
    out
}

/// Whether bytes are text.
fn readable(b: &[u8]) -> bool {
    std::str::from_utf8(b).is_ok_and(|s| {
        s.bytes()
            .all(|b| b >= 32 && b != 127 || matches!(b, 9 | 10 | 13))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_come_back_however_they_were_written() {
        let bytes: Vec<u8> = (0..700u32).map(|i| ((i * i) >> 3) as u8).collect();
        for n in [0, 1, 2, 3, 4, 299, 300, 301, 700] {
            for k in 0..32 {
                let way = Way {
                    url: k & 1 != 0,
                    filled: k & 2 != 0,
                    escaped: k & 4 != 0,
                    wide: k & 8 != 0,
                    line: if k & 16 != 0 { 76 } else { 0 },
                };
                let text = write(&bytes[..n], way);
                if let Some((back, how)) = read(&text) {
                    assert_eq!(back, &bytes[..n]);
                    assert_eq!(write(&back, how), text);
                    let mut head = Vec::new();
                    how.put(&mut head);
                    assert_eq!(Way::take(&mut head.as_slice()), Some(how));
                } else {
                    // Only what no writer writes is left out.
                    assert!(n < 700 && way.url && way.escaped);
                }
            }
        }
    }

    #[test]
    fn letters_are_found_where_they_stand_for_something() {
        let page = b"<p>Hello there, nothing of this is a letter for a byte.</p>".repeat(4);
        let mut text = b"<img src=\"data:image/svg+xml;base64,".to_vec();
        let from = text.len();
        text.extend(write(
            &page,
            Way {
                filled: true,
                ..Way::default()
            },
        ));
        let to = text.len();
        text.extend_from_slice(b"\"/> and ");
        // Many letters that stand for nothing.
        text.extend_from_slice(&b"abcdefghijklmnop".repeat(20));
        assert_eq!(places(&text, |_| false), [(from, to - from, page)]);
        assert!(places(&[b'a'; 500], |_| false).is_empty());
        // As some writers of JSON have it, from the first letter on.
        let bytes = [255u8; 90];
        let way = Way {
            filled: true,
            escaped: true,
            ..Way::default()
        };
        let mut text = b"{\"image\":\"data:image\\/png;base64,".to_vec();
        let from = text.len();
        text.extend(write(&bytes, way));
        let to = text.len();
        text.push(b'"');
        assert_eq!(
            places(&text, |_| false),
            [(from, to - from, bytes.to_vec())]
        );
    }
}
