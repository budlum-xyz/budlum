//! KSC1, the sound of an edit: which sources play, from which sample, how
//! loud. Two channels of 48 000 `i16` samples a second, integers only. What
//! the voices do not explain is a difference track beside this record.

use super::Refusal;

/// A gain is given at whole steps of 20 milliseconds and runs straight
/// between them.
pub const STEP: u64 = 960;
/// The gain that changes nothing.
///
/// Convenience: the gain of a voice that is heard as it is, for who writes a
/// score.
pub const UNITY: i16 = 512;
const MAX_VOICES: usize = 64;

/// One source: at sample `t` of the edit it plays its sample `t + shift`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Voice {
    pub content_id: [u8; 32],
    pub shift: i64,
    /// Steps from the point before (the first from the start), and the gain
    /// in 1/512. Silent before the first point and after the last.
    pub gains: Vec<(u16, i16)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Score {
    pub samples: u64,
    pub voices: Vec<Voice>,
}

impl Voice {
    /// The gain at sample `t`, in 1/512 of 1/512.
    fn gain(&self, t: u64) -> i64 {
        let (mut from, mut before) = (0u64, None);
        for (steps, gain) in &self.gains {
            let to = from + u64::from(*steps) * STEP;
            if t < to || (t == to && before.is_none()) {
                let Some(g) = before else {
                    return if t == to { i64::from(*gain) << 9 } else { 0 };
                };
                let (a, b) = (i64::from(g) << 9, i64::from(*gain) << 9);
                return a + ((b - a) * (t - from) as i64).div_euclid((to - from) as i64);
            }
            (from, before) = (to, Some(*gain));
        }
        match before {
            Some(g) if t == from => i64::from(g) << 9,
            _ => 0,
        }
    }
}

impl Score {
    /// Plays from sample `from` into `out`. `fetch(voice, sample)` gives a
    /// sample of a source, or `None` outside it.
    pub fn play(
        &self,
        from: u64,
        out: &mut [[i16; 2]],
        fetch: impl Fn(usize, u64) -> Option<[i16; 2]>,
    ) {
        for (i, o) in out.iter_mut().enumerate() {
            let t = from + i as u64;
            let mut sum = [0i64; 2];
            for (v, voice) in self.voices.iter().enumerate().filter(|_| t < self.samples) {
                let at = u64::try_from(t as i64 + voice.shift).ok();
                if let Some(s) = at.and_then(|at| fetch(v, at)) {
                    let g = voice.gain(t);
                    (0..2).for_each(|c| sum[c] += g * i64::from(s[c]));
                }
            }
            *o = sum.map(|s| ((s + (1 << 17)) >> 18).clamp(-32_768, 32_767) as i16);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = [
            &b"KSC1"[..],
            &self.samples.to_le_bytes(),
            &(self.voices.len() as u16).to_le_bytes(),
        ]
        .concat();
        for v in &self.voices {
            o.extend(
                [
                    &v.content_id[..],
                    &v.shift.to_le_bytes(),
                    &(v.gains.len() as u16).to_le_bytes(),
                ]
                .concat(),
            );
            v.gains
                .iter()
                .for_each(|(s, g)| o.extend([s.to_le_bytes(), g.to_le_bytes()].concat()));
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, Refusal> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], Refusal> {
            let (head, rest) = b.split_at_checked(n).ok_or(Refusal::Shape)?;
            *b = rest;
            Ok(head)
        }
        let two = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]);
        let b = &mut { b };
        if take(b, 4)? != b"KSC1" {
            return Err(Refusal::Shape);
        }
        let samples = u64::from_le_bytes(take(b, 8)?.try_into().expect("8"));
        let n = usize::from(two(take(b, 2)?));
        // a day of sound, and places no further off than a year
        if n > MAX_VOICES || samples > 48_000 * 86_400 {
            return Err(Refusal::Bounds);
        }
        let mut voices = Vec::with_capacity(n);
        for _ in 0..n {
            let content_id = take(b, 32)?.try_into().expect("32");
            let shift = i64::from_le_bytes(take(b, 8)?.try_into().expect("8"));
            let points = usize::from(two(take(b, 2)?));
            let gains: Vec<(u16, i16)> = take(b, 4 * points)?
                .chunks_exact(4)
                .map(|p| (two(p), two(&p[2..]) as i16))
                .collect();
            // only the first point may stand at the start
            if shift.unsigned_abs() > 48_000 * 86_400 * 366
                || gains.iter().skip(1).any(|p| p.0 == 0)
            {
                return Err(Refusal::Bounds);
            }
            voices.push(Voice {
                content_id,
                shift,
                gains,
            });
        }
        if b.is_empty() {
            Ok(Self { samples, voices })
        } else {
            Err(Refusal::Shape)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Two seconds: music that ducks under a voice, and fades.
    fn score() -> Score {
        let music = Voice {
            content_id: [1; 32],
            shift: 2_270_537,
            gains: vec![(0, 0), (15, 317), (20, 317), (10, 113), (30, 113), (24, 0)],
        };
        let voice = Voice {
            content_id: [2; 32],
            shift: -38_389,
            gains: vec![(40, 922), (45, 900)],
        };
        Score {
            samples: 96_000,
            voices: vec![music, voice],
        }
    }
    fn source(v: usize, at: u64) -> Option<[i16; 2]> {
        let wave = |k: u64| ((at * k % 65_536) as i64 - 32_768) as i16;
        (at < 3_000_000 && (v == 0 || at < 40_000)).then(|| [wave(211 + v as u64), wave(97)])
    }

    #[test]
    fn one_voice_at_unity_is_its_source() {
        let whole = Voice {
            content_id: [0; 32],
            shift: 5,
            gains: vec![(0, UNITY), (100, UNITY)],
        };
        let s = Score {
            samples: 96_000,
            voices: vec![whole],
        };
        let mut out = vec![[0; 2]; 96_000];
        s.play(0, &mut out, source);
        assert!(out
            .iter()
            .enumerate()
            .all(|(t, o)| Some(*o) == source(0, t as u64 + 5)));
    }

    #[test]
    fn a_score_plays_the_same_in_one_piece_and_in_many() {
        let s = score();
        let mut whole = vec![[7; 2]; 97_000];
        s.play(0, &mut whole, source);
        let mut parts = vec![[9; 2]; 97_000];
        parts
            .chunks_mut(733)
            .enumerate()
            .for_each(|(i, p)| s.play(733 * i as u64, p, source));
        assert_eq!(whole, parts);
        assert!(whole[96_000..].iter().all(|o| *o == [0, 0]));
        let bytes: Vec<u8> = whole
            .iter()
            .flatten()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        assert_eq!(
            Sha256::digest(bytes)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>(),
            "a3f517e99c1fe82d8a559ad60e89b98d7d684d577a4313fb2b8945315108ce70"
        );
        assert_eq!(
            Sha256::digest(s.encode())
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>(),
            "cae9e014f0d70086162d0a052d40f6e1cacf54118f57f719345d72b8f0b18f22"
        );
    }

    #[test]
    fn a_broken_score_is_refused_and_never_panics() {
        let b = score().encode();
        assert_eq!(b.len(), 14 + 2 * 42 + 4 * 8);
        assert_eq!(Score::decode(&b), Ok(score()));
        (0..b.len()).for_each(|n| assert!(Score::decode(&b[..n]).is_err()));
        assert_eq!(Score::decode(&[&b[..], &[0]].concat()), Err(Refusal::Shape));
        for i in 0..8 * b.len() {
            let mut c = b.clone();
            c[i / 8] ^= 1 << (i % 8);
            if let Ok(s) = Score::decode(&c) {
                assert_eq!(s.encode(), c);
                s.play(47_000, &mut [[0; 2]; 64], source);
            }
        }
    }
}
