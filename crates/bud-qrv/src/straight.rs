//! Scenes no machine shortens.
//!
//! A film, a photograph, a sound recording and an encrypted file carry bytes
//! that are differences already: every value comes as often as every other,
//! whatever stands before it. A machine only loses time on them. The writer
//! counts the bytes of a scene, which takes a few millionths of a second, and
//! lets such scenes go straight. A wrong choice costs bytes and nothing else.

use crate::machine::SCENE_BYTES;

/// 256 times `n log2 n`, for every count a scene can have.
const fn weights() -> [u32; SCENE_BYTES + 1] {
    let mut out = [0u32; SCENE_BYTES + 1];
    let mut n = 1u64;
    while n <= SCENE_BYTES as u64 {
        // The logarithm with sixteen bits after the point, by squaring.
        let whole = 63 - n.leading_zeros() as u64;
        let mut x = (n << 30) >> whole;
        let mut log = whole;
        let mut i = 0;
        while i < 16 {
            x = (x * x) >> 30;
            log <<= 1;
            if x >> 31 != 0 {
                x >>= 1;
                log |= 1;
            }
            i += 1;
        }
        out[n as usize] = ((n * log) >> 8) as u32;
        n += 1;
    }
    out
}

static WEIGHTS: [u32; SCENE_BYTES + 1] = weights();

/// Bits a byte of these counts needs at least, in 1/256.
fn bits(counts: &[u16; 256], of: usize) -> u32 {
    let sum: u32 = counts.iter().map(|&c| WEIGHTS[usize::from(c)]).sum();
    (WEIGHTS[of] - sum) / of as u32
}

/// Bytes too few to judge.
const LEAST: usize = 1_024;

/// Whether the bytes of a scene come as evenly as chance deals them, and so
/// do their steps from the byte one, two, three and four places before.
#[must_use]
pub fn even(scene: &[u8]) -> bool {
    let n = scene.len();
    if !(LEAST..=SCENE_BYTES).contains(&n) {
        return false;
    }
    // Chance itself falls short of eight bits by 184 / n.
    let floor = 2_048 - (184 * 256 / n) as u32 - 14;
    let mut counts = [0u16; 256];
    for &b in scene {
        counts[usize::from(b)] += 1;
    }
    bits(&counts, n) >= floor
        && (1..=4).all(|step| {
            let mut counts = [0u16; 256];
            for (a, b) in scene.iter().zip(&scene[step..]) {
                counts[usize::from(b.wrapping_sub(*a))] += 1;
            }
            bits(&counts, n - step) >= floor
        })
}

/// Which scenes of `stream` are even.
#[must_use]
pub fn scenes(stream: &[u8]) -> Vec<bool> {
    stream.chunks(SCENE_BYTES).map(even).collect()
}
