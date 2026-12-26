//! The glyphs of a Type 1 font.
//!
//! A PDF made by TeX carries its fonts under two ciphers whose keys the
//! format itself names, so the same letter is other bytes in every document
//! and nothing in them can be expected. Taking the ciphers off is exact both
//! ways: a letter drawn once is known in the next document.
//!
//! Opened, a font is as long as it was, and eight bytes more: where the
//! first cipher starts and ends.

/// How an opened font begins; an opened photograph never does.
pub const FIRST: u8 = b'%';
/// The keys the format names: of the whole part, of one glyph.
const PART: u16 = 55_665;
const GLYPH: u16 = 4_330;

/// `bytes` with the cipher of `key` off, or on again.
fn turn(bytes: &mut [u8], key: u16, on: bool) {
    let mut r = key;
    for b in bytes {
        let was = *b;
        *b ^= (r >> 8) as u8;
        let coded = if on { *b } else { was };
        r = (u16::from(coded).wrapping_add(r))
            .wrapping_mul(52_845)
            .wrapping_add(22_719);
    }
}

/// Turn every glyph and subroutine of `part`, which reads as text around
/// them: a length, `RD` or `-|`, a space, and so many bytes.
fn glyphs(part: &mut [u8], on: bool) {
    let mut i = 0;
    while i + 4 < part.len() {
        let mark = &part[i..i + 4];
        if mark != b" RD " && mark != b" -| " {
            i += 1;
            continue;
        }
        let digits = part[..i]
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_digit())
            .count()
            .min(6);
        let len = part[i - digits..i]
            .iter()
            .fold(0, |n, d| n * 10 + usize::from(d - b'0'));
        i += 4;
        if digits > 0 && len <= part.len() - i {
            turn(&mut part[i..i + len], GLYPH, on);
            i += len;
        }
    }
}

/// Whether `b` is such a font.
#[must_use]
pub fn is(b: &[u8]) -> bool {
    b.starts_with(b"%!PS-AdobeFont") || b.starts_with(b"%!FontType1")
}

/// The font `b`, its ciphers off.
#[must_use]
pub fn open(b: &[u8]) -> Option<Vec<u8>> {
    let from = b
        .windows(6)
        .position(|w| w.starts_with(b"eexec") && w[5].is_ascii_whitespace())?
        + 6;
    // Behind the part stand zeros and a last word, as they are.
    let trim = |b: &[u8], of: &[u8]| b.iter().rposition(|c| !of.contains(c)).map_or(0, |p| p + 1);
    let mut to = trim(b, b"\r\n ");
    to -= if b[..to].ends_with(b"cleartomark") {
        11
    } else {
        0
    };
    let zeros = trim(&b[..to], b"0\r\n ");
    to = if to - zeros >= 256 { zeros } else { b.len() };
    if !is(b) || to < from {
        return None;
    }
    let mut out = b.to_vec();
    turn(&mut out[from..to], PART, false);
    glyphs(&mut out[from..to], false);
    out.extend_from_slice(&u32::try_from(from).ok()?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(to).ok()?.to_le_bytes());
    Some(out)
}

/// The font whose opened bytes are `shown`.
#[must_use]
pub fn close(shown: &[u8]) -> Option<Vec<u8>> {
    let (font, ends) = shown.split_last_chunk::<8>()?;
    let [a, b, c, d, rest @ ..] = *ends;
    let (from, to) = (
        u32::from_le_bytes([a, b, c, d]) as usize,
        u32::from_le_bytes(rest) as usize,
    );
    let mut out = font.to_vec();
    let part = out.get_mut(from..to)?;
    glyphs(part, true);
    turn(part, PART, true);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_font_comes_back() {
        let mut part = b"abcddup 5 9 RD 123456789 NP /A 12 -| ............ |- 7 RD 12".to_vec();
        let plain = part.clone();
        glyphs(&mut part, true);
        turn(&mut part, PART, true);
        let mut font = b"%!PS-AdobeFont-1.0: X\ncurrentfile eexec\n".to_vec();
        font.extend_from_slice(&part);
        for zeros in [0, 512] {
            let mut font = font.clone();
            if zeros > 0 {
                font.extend_from_slice(&[b'0'; 512]);
                font.extend_from_slice(b"\ncleartomark\n");
            }
            let shown = open(&font).unwrap();
            assert!(shown.windows(plain.len()).any(|w| w == plain));
            assert!(close(&shown).unwrap() == font);
        }
        // Bytes that only begin like one come back too.
        let mut any: Vec<u8> = (0..4_000u32).map(|i| ((i * i) >> 3) as u8).collect();
        any.splice(..0, *b"%!FontType1 eexec 7 RD 90000 RD 3 -| ");
        assert!(close(&open(&any).unwrap()).unwrap() == any);
        assert!(close(b"%!").is_none() && close(&[255; 9]).is_none());
    }
}
