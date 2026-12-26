//! The family of the QR codes B.U.D. draws.
//!
//! Symbols of one version, level, mask and payload length differ only in
//! their payload, and that difference is linear: a symbol is `A · payload ⊕
//! c`, where `c` holds the function patterns, the mask, the mode, the count
//! and the padding. Three things follow, and this module does them:
//!
//! - the sum of two symbols and the symbol of zeros is the symbol of the
//!   sum of their payloads, which any reader reads;
//! - of an odd number of scenes and their sum, a lost one comes back from
//!   the others;
//! - a symbol is checked without decoding it: its check modules are
//!   computed from its data modules and compared.
//!
//! The tables come from the placement in `encode.rs`. A symbol of another
//! mask or version is not of the family and is left as it is.

use super::encode::{block_checks, codewords, Plan, QrError};
use super::matrix::QrMatrix;
use crate::frame::BUD_FRAME_HEADER_LEN;
use crate::limits::Profile;
use qrcode::types::EcLevel;

/// The mask every symbol of the family carries.
pub const MASK: u8 = 0;

/// What a picture showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scene {
    /// A symbol of the family, whole: its payload.
    Ours(Vec<u8>),
    /// Any other symbol, module for module as it came.
    AsIs(QrMatrix),
}

/// Symbols of one version, level L, mask 0 and one payload length.
pub struct QrFamily {
    /// ISO version, 1 to 40.
    pub version: u8,
    /// The error correction level.
    pub ec: EcLevel,
    /// The mask pattern.
    pub mask: u8,
    /// Payload bytes of every member.
    pub payload_len: usize,
    side: usize,
    /// The symbol of zero codewords: patterns, format, version, mask.
    base: Vec<bool>,
    function: Vec<bool>,
    /// Where bit `i` of the codeword stream stands, row by row.
    order: Vec<usize>,
    /// How many bits of the stream carry data; the rest are checks.
    data_bits: usize,
    blocks: Vec<usize>,
    checks: usize,
    /// The codeword stream of a payload of zeros.
    zero: Vec<u8>,
}

impl std::fmt::Debug for QrFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrFamily")
            .field("version", &self.version)
            .field("ec", &self.ec)
            .field("mask", &self.mask)
            .field("payload_len", &self.payload_len)
            .finish_non_exhaustive()
    }
}

impl QrFamily {
    /// The family of symbols of `version` whose payloads are `payload_len`
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`QrError::TooLong`] when no symbol of the version holds them.
    pub fn new(version: u8, payload_len: usize) -> Result<Self, QrError> {
        let zero = codewords(&vec![0; payload_len], version)?;
        let plan = Plan::new(version, MASK).ok_or(QrError::TooLong(payload_len))?;
        let side = plan.side;
        Ok(Self {
            version,
            ec: EcLevel::L,
            mask: MASK,
            payload_len,
            side,
            base: plan.base.concat(),
            function: plan.function.concat(),
            order: plan.cells.iter().map(|(r, c)| r * side + c).collect(),
            data_bits: plan.blocks.iter().sum::<usize>() * 8,
            blocks: plan.blocks,
            checks: plan.checks,
            zero,
        })
    }

    /// The family of the frames a P0 object is broadcast in, its tables
    /// built once.
    #[must_use]
    pub fn broadcast() -> Option<&'static Self> {
        static FAMILY: std::sync::OnceLock<Option<QrFamily>> = std::sync::OnceLock::new();
        FAMILY
            .get_or_init(|| {
                let frame = BUD_FRAME_HEADER_LEN + usize::from(Profile::P0.symbol_size);
                Self::new(Profile::P0.qr_version, frame).ok()
            })
            .as_ref()
    }

    /// Modules on a side.
    #[must_use]
    pub const fn side(&self) -> usize {
        self.side
    }

    /// The function patterns, format and version words, row by row.
    #[must_use]
    pub fn function(&self) -> &[bool] {
        &self.function
    }

    /// The modules of the data bits, in the order of the stream.
    ///
    /// Convenience: the place of the data bits; the tests of
    /// `crates/bud-core/src/qr/family.rs` read it.
    #[must_use]
    pub fn data_cells(&self) -> &[usize] {
        self.order.get(..self.data_bits).unwrap_or_default()
    }

    /// The modules of the check bits, in the order of the stream.
    ///
    /// Convenience: the place of the check bits; the tests of
    /// `crates/bud-core/src/qr/family.rs` read it.
    #[must_use]
    pub fn check_cells(&self) -> &[usize] {
        self.order.get(self.data_bits..).unwrap_or_default()
    }

    fn matrix(&self, dark: Vec<bool>) -> QrMatrix {
        QrMatrix {
            version: i16::from(self.version),
            width: u32::try_from(self.side).unwrap_or(0),
            dark,
            ec: self.ec,
            mask: self.mask,
        }
    }

    fn drawn(&self, stream: &[u8]) -> QrMatrix {
        let mut dark = self.base.clone();
        let bits = stream
            .iter()
            .flat_map(|byte| (0..8).map(move |q| (byte >> (7 - q)) & 1 != 0));
        for (&at, bit) in self.order.iter().zip(bits) {
            if let Some(module) = dark.get_mut(at) {
                *module ^= bit;
            }
        }
        self.matrix(dark)
    }

    /// The symbol of `payload`.
    ///
    /// # Errors
    ///
    /// [`QrError::TooLong`] when it is not of the family's length.
    pub fn scene(&self, payload: &[u8]) -> Result<QrMatrix, QrError> {
        if payload.len() != self.payload_len {
            return Err(QrError::TooLong(payload.len()));
        }
        Ok(self.drawn(&codewords(payload, self.version)?))
    }

    /// The symbol whose payload is all zeros.
    ///
    /// Convenience: `fuzz/fuzz_targets/bud_qr_family_read.rs` starts from it.
    #[must_use]
    pub fn zero_scene(&self) -> QrMatrix {
        self.drawn(&self.zero)
    }

    /// Whether a symbol has the family's side and carries its function
    /// patterns, version and format words, which name the level and mask.
    #[must_use]
    pub fn is_member(&self, m: &QrMatrix) -> bool {
        m.dark.len() == self.base.len()
            && self
                .function
                .iter()
                .zip(self.base.iter().zip(&m.dark))
                .all(|(taken, (own, seen))| !taken || own == seen)
    }

    /// The codeword stream as it stands, unmasked; `None` when a module no
    /// codeword reaches is not what the encoder leaves there.
    fn stream(&self, m: &QrMatrix) -> Option<Vec<u8>> {
        let mut rest: Vec<bool> = m
            .dark
            .iter()
            .zip(&self.base)
            .map(|(seen, own)| seen != own)
            .collect();
        let mut stream = Vec::with_capacity(self.order.len() / 8);
        for cells in self.order.chunks_exact(8) {
            let mut byte = 0u8;
            for &at in cells {
                let bit = std::mem::take(rest.get_mut(at)?);
                byte = (byte << 1) | u8::from(bit);
            }
            stream.push(byte);
        }
        (!rest.contains(&true)).then_some(stream)
    }

    /// The data of each block and the checks that stand beside it.
    fn split(&self, stream: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut next = stream.iter().copied();
        let mut parts = vec![(Vec::new(), Vec::new()); self.blocks.len()];
        for i in 0..self.blocks.iter().copied().max()? {
            for (part, len) in parts.iter_mut().zip(&self.blocks) {
                if i < *len {
                    part.0.push(next.next()?);
                }
            }
        }
        for _ in 0..self.checks {
            for part in &mut parts {
                part.1.push(next.next()?);
            }
        }
        Some(parts)
    }

    /// The payload of a member that is whole, read without the decoder.
    #[must_use]
    pub fn read(&self, m: &QrMatrix) -> Option<Vec<u8>> {
        if !self.is_member(m) {
            return None;
        }
        let stream = self.stream(m)?;
        let mut data = Vec::with_capacity(self.data_bits / 8);
        for (block, checks) in self.split(&stream)? {
            if block_checks(&block, self.checks) != checks {
                return None;
            }
            data.extend(block);
        }
        // Mode, count, terminator and padding are the family's own.
        let head = if self.version < 10 { 12 } else { 20 };
        let nibble = |i: usize| {
            let byte = data.get(i / 2)?;
            Some(if i.is_multiple_of(2) {
                byte >> 4
            } else {
                byte & 15
            })
        };
        let payload = (0..self.payload_len)
            .map(|i| Some((nibble(head / 4 + 2 * i)? << 4) | nibble(head / 4 + 2 * i + 1)?))
            .collect::<Option<Vec<u8>>>()?;
        (codewords(&payload, self.version).ok()? == stream).then_some(payload)
    }

    /// Whether a symbol is a whole one of the family: its checks are what
    /// its data gives, and everything its payload does not decide is as the
    /// encoder draws it. One module changed anywhere is enough to fail.
    ///
    /// WIRING: for a reader that only asks whether a frame is whole;
    /// `QrFamily` in `crates/bud-core/src/qr/layout.rs` reads the payload in
    /// the same step.
    #[must_use]
    pub fn syndrome_ok(&self, m: &QrMatrix) -> bool {
        self.read(m).is_some()
    }

    /// The symbol whose payload is the sum of the two payloads: the two
    /// symbols and the symbol of zeros added module by module. `None` for a
    /// symbol outside the family.
    #[must_use]
    pub fn difference(&self, a: &QrMatrix, b: &QrMatrix) -> Option<QrMatrix> {
        self.parity(&[a, b])
    }

    /// The symbol whose payload is the sum of all the payloads. Sent beside
    /// its scenes it gives any one of them back: the sum of the others.
    #[must_use]
    pub fn parity(&self, scenes: &[&QrMatrix]) -> Option<QrMatrix> {
        if scenes.is_empty() || !scenes.iter().all(|m| self.is_member(m)) {
            return None;
        }
        // An odd number of symbols already carries the constant part once.
        let mut dark = if scenes.len().is_multiple_of(2) {
            self.zero_scene().dark
        } else {
            vec![false; self.base.len()]
        };
        for m in scenes {
            for (sum, module) in dark.iter_mut().zip(&m.dark) {
                *sum ^= module;
            }
        }
        Some(self.matrix(dark))
    }

    /// What a symbol is to the family.
    #[must_use]
    pub fn see(&self, m: QrMatrix) -> Scene {
        match self.read(&m) {
            Some(payload) => Scene::Ours(payload),
            None => Scene::AsIs(m),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bof1::Object;
    use crate::frame::{frames_for_object_bytes, BudFrame};
    use crate::meter::Meter;

    fn payload(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 9) as u8
            })
            .collect()
    }

    /// What an ordinary reader reads.
    fn reader(m: &QrMatrix) -> Option<Vec<u8>> {
        let side = m.width as usize;
        let grid = rqrr::SimpleGrid::from_func(side, |x, y| m.dark[y * side + x]);
        let mut out = Vec::new();
        rqrr::Grid::new(grid).decode_to(&mut out).ok()?;
        Some(out)
    }

    fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b).map(|(a, b)| a ^ b).collect()
    }

    #[test]
    fn the_difference_of_two_symbols_is_the_symbol_of_the_difference() {
        for (version, len) in [
            (1u8, 17),
            (6, 100),
            (7, 154),
            (10, 200),
            (27, 1_465),
            (40, 2_937),
        ] {
            let family = QrFamily::new(version, len).unwrap();
            let (a, b, c) = (payload(3, len), payload(5, len), payload(7, len));
            let [sa, sb, sc] = [&a, &b, &c].map(|p| family.scene(p).unwrap());
            let sum = family.difference(&sa, &sb).unwrap();
            assert_eq!(sum, family.scene(&xor(&a, &b)).unwrap(), "{version}");
            assert_eq!(reader(&sum).unwrap(), xor(&a, &b), "{version}");
            assert_eq!(family.read(&sum).unwrap(), xor(&a, &b));
            // Three scenes and their parity: the lost one comes back.
            let parity = family.parity(&[&sa, &sb, &sc]).unwrap();
            assert_eq!(family.parity(&[&parity, &sa, &sc]).unwrap(), sb);
            assert_eq!(family.parity(&[&sa, &sa]).unwrap(), family.zero_scene());
        }
    }

    #[test]
    fn the_family_draws_what_the_encoder_draws() {
        for (version, len) in [(2u8, 30), (9, 230), (25, 700), (40, 2_937)] {
            let family = QrFamily::new(version, len).unwrap();
            let p = payload(11, len);
            let drawn = QrMatrix::encode_version(&p, version).unwrap();
            if drawn.mask == MASK {
                assert_eq!(family.scene(&p).unwrap(), drawn);
            }
            assert_eq!(reader(&family.scene(&p).unwrap()).unwrap(), p);
            let cells = family.data_cells().len() + family.check_cells().len();
            let patterns = family.function().iter().filter(|f| **f).count();
            let left = family.side() * family.side() - cells - patterns;
            assert!(left < 8, "{version}: {left}");
        }
        assert!(QrFamily::new(1, 18).is_err());
        assert!(QrFamily::new(41, 1).is_err());
    }

    #[test]
    fn a_flipped_module_fails_the_syndrome_without_decoding() {
        let family = QrFamily::new(3, 40).unwrap();
        let scene = family.scene(&payload(9, 40)).unwrap();
        assert!(family.syndrome_ok(&scene));
        for at in 0..scene.dark.len() {
            let mut hurt = scene.clone();
            hurt.dark[at] ^= true;
            assert!(!family.syndrome_ok(&hurt), "module {at}");
        }
        // One to five modules of a full scene.
        let family = QrFamily::new(40, 2_937).unwrap();
        let scene = family.scene(&payload(13, 2_937)).unwrap();
        for few in 1..=5 {
            let mut hurt = scene.clone();
            for k in 0..few {
                hurt.dark[1_000 * few + 4_111 * k] ^= true;
            }
            assert!(!family.syndrome_ok(&hurt), "{few}");
            // The decoder repairs what the check only names.
            assert!(reader(&hurt).is_some());
        }
    }

    #[test]
    fn a_scene_outside_the_family_is_kept_as_is() {
        let family = QrFamily::new(5, 60).unwrap();
        let ours = family.scene(&payload(1, 60)).unwrap();
        assert_eq!(family.see(ours.clone()), Scene::Ours(payload(1, 60)));
        // Another length, another version, another mask, another writer's
        // padding, and a scene with a speck on it.
        let mut others = vec![
            QrFamily::new(5, 59)
                .unwrap()
                .scene(&payload(1, 59))
                .unwrap(),
            QrFamily::new(6, 60)
                .unwrap()
                .scene(&payload(1, 60))
                .unwrap(),
        ];
        let plan = |mask| Plan::new(5, mask).unwrap().base.concat();
        let mut masked = ours.clone();
        for (module, (a, b)) in masked.dark.iter_mut().zip(plan(0).iter().zip(plan(3))) {
            *module ^= a ^ b;
        }
        masked.mask = 3;
        assert_eq!(reader(&masked).unwrap(), payload(1, 60));
        others.push(masked);
        let mut speck = ours.clone();
        speck.dark[20 * 37 + 20] ^= true;
        others.push(speck);
        for other in others {
            assert_eq!(family.see(other.clone()), Scene::AsIs(other.clone()));
            if other.mask != MASK || other.dark.len() != ours.dark.len() {
                assert!(family.difference(&ours, &other).is_none());
            }
        }
    }

    #[test]
    fn a_qr_film_imports_back_to_its_object_bit_for_bit() {
        let content = payload(21, 40_000);
        let object = Object::public_coded(crate::bof1::CODEC_RAW, content.clone(), &content)
            .unwrap()
            .encode()
            .unwrap();
        let frames = frames_for_object_bytes(&object, &Profile::P0, 0).unwrap();
        let wires: Vec<Vec<u8>> = frames.iter().map(BudFrame::encode_wire).collect();
        let family = QrFamily::new(40, wires[0].len()).unwrap();
        let film: Vec<QrMatrix> = wires.iter().map(|w| family.scene(w).unwrap()).collect();
        // One scene is lost on the way; the parity beside the film has it.
        let all: Vec<&QrMatrix> = film.iter().collect();
        let parity = family.parity(&all).unwrap();
        let mut left: Vec<&QrMatrix> = film.iter().skip(1).collect();
        left.push(&parity);
        let first = family.parity(&left).unwrap();
        assert_eq!(first, film[0]);
        let mut back = Vec::new();
        for scene in std::iter::once(&first).chain(&film[1..]) {
            let Scene::Ours(wire) = family.see(scene.clone()) else {
                panic!("a scene of the film is not of its family");
            };
            let frame = BudFrame::decode_wire(&wire, &mut Meter::for_object(1 << 20)).unwrap();
            back.extend(frame.data);
        }
        back.truncate(object.len());
        assert_eq!(back, object);
    }
}
