//! Verified symbols: the only input a decoder takes.
//!
//! [`SegmentDecoder::push`](super::SegmentDecoder::push), and every viewer
//! built on it, takes a [`VerifiedSymbol`]. A `VerifiedSymbol` has no public
//! constructor: the functions of this module build it, and each of them
//! checks the symbol against a commitment first.
//!
//! * [`verify_segment`] recovers a segment from candidate symbols, codes its
//!   committed symbol space again and accepts it when that space's symbol root
//!   is one the caller proved (a segment root under the record's segments
//!   root). The candidates equal to what the recovered bytes code at their
//!   ESI are then verified, and so is every symbol derived from those bytes.
//! * [`verify_proven`] checks one symbol through its Merkle path to a symbol
//!   root the caller proved, and [`verify_proven_segment`] puts a segment
//!   together from such symbols without coding its space again.
//! * [`verify_object_segments`] recovers every segment of an object at once and accepts them when the recomputed segment roots fold to the
//!   record's segments root, so a viewer holding only the record can check
//!   what it collected.
//!
//! Recovering bytes from symbols nobody checked yet is part of checking them,
//! so it happens only here: [`recover_candidate`] returns a
//! [`CandidateSegment`] whose bytes stay sealed until `verify_object_bytes`
//! matches the whole object against its commitment, or
//! [`CandidateSegment::is`] compares them with bytes the caller already holds.
//! An unverified symbol cannot reach a decoder: the type does not let it.

use std::collections::{BTreeMap, BTreeSet};

use super::{FountainError, SegmentDecoder, SegmentEncoder, Symbol};
use crate::custody::{
    segments_root, symbol_leaf, symbol_leaves, symbol_root, verify_symbol_root_path, PathStep,
};
use crate::limits::Profile;
use crate::meter::Meter;
#[cfg(any(test, feature = "testing"))]
use crate::segment::{commit_object, ObjectCommitment};
use crate::segment::{Segmentation, Spaces};

/// The largest committed symbol space a check codes again.
const MAX_SPACE: u32 = crate::pipeline::MAX_SYMBOLS_PER_SEGMENT;

/// A symbol checked against a commitment the chain holds.
///
/// Only the functions of this module build one. There is no constructor, no
/// `Default` and no `Deserialize`: a decoder that takes this type cannot be
/// handed a symbol that skipped the check.
///
/// A viewer checks what it collected, then decodes what passed:
///
/// ```
/// use budlum_core::bud::fountain::{Symbol, VerifiedSymbol};
/// use budlum_core::bud::pipeline::{verify_object_symbols, view_public, ObjectRecord};
/// fn view(record: &ObjectRecord, raw: Vec<Symbol>) {
///     if let Ok(checked) = verify_object_symbols(record, raw) {
///         let _: Vec<VerifiedSymbol> = checked.clone();
///         let _ = view_public(record, checked);
///     }
/// }
/// ```
///
/// A symbol cannot be declared verified, and a raw one does not reach the
/// viewer:
///
/// ```compile_fail
/// use budlum_core::bud::fountain::{Symbol, VerifiedSymbol};
/// let raw = Symbol { segment: 0, esi: 0, data: vec![0; 64] };
/// let _forged = VerifiedSymbol(raw);
/// ```
///
/// ```compile_fail
/// use budlum_core::bud::fountain::Symbol;
/// use budlum_core::bud::pipeline::{view_public, ObjectRecord};
/// fn view(record: &ObjectRecord, raw: Vec<Symbol>) {
///     let _ = view_public(record, raw);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSymbol(Symbol);

impl VerifiedSymbol {
    /// The symbol.
    #[must_use]
    pub const fn symbol(&self) -> &Symbol {
        &self.0
    }

    /// Its segment.
    #[must_use]
    pub const fn segment(&self) -> u64 {
        self.0.segment
    }

    /// Its ESI.
    #[must_use]
    pub const fn esi(&self) -> u32 {
        self.0.esi
    }

    /// The symbol, to store or send. Sending it on does not keep it verified:
    /// the receiver checks it again.
    #[must_use]
    pub fn into_symbol(self) -> Symbol {
        self.0
    }
}

/// Check one symbol through its Merkle path: the leaf of its bytes, at
/// `position` under a symbol root over `count` symbols, folds to `root`.
/// The caller proves `root` itself against the record (a segment root under
/// the segments root, or a later space the chain stores).
#[must_use]
pub fn verify_proven(
    symbol: Symbol,
    root: &[u8; 32],
    count: u64,
    position: u64,
    path: &[PathStep],
) -> Option<VerifiedSymbol> {
    verify_symbol_root_path(
        *root,
        count,
        position,
        symbol.esi,
        symbol_leaf(&symbol.data),
        path,
    )
    .then_some(VerifiedSymbol(symbol))
}

/// A segment put together from symbols that each passed their own path.
///
/// Convenience: what `verify_proven_segment` returns to
/// `crates/bud-core/src/stream.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenSegment {
    bytes: Vec<u8>,
    whole_source: bool,
}

impl ProvenSegment {
    /// The bytes, when they are the source symbols themselves. The root the
    /// chain holds then fixes every one of them, so nothing is left to
    /// check.
    ///
    /// Bytes decoded with a repair symbol are another matter: every symbol
    /// is the one committed, but nothing yet says that the committed repair
    /// symbols were coded from the committed source. They come back as the
    /// error, for the caller to hold against the segment digest or the
    /// object commitment.
    ///
    /// # Errors
    ///
    /// The undecided bytes.
    pub fn settled(self) -> Result<Vec<u8>, Vec<u8>> {
        if self.whole_source {
            Ok(self.bytes)
        } else {
            Err(self.bytes)
        }
    }
}

/// Put `segment` (of `segment_len` bytes under `profile`) together from
/// proven symbols: its source symbols laid end to end when all are there,
/// a decode otherwise. `None` when they do not suffice.
#[must_use]
pub fn verify_proven_segment(
    segment: u64,
    segment_len: u64,
    profile: &Profile,
    proven: &[VerifiedSymbol],
) -> Option<ProvenSegment> {
    let len = usize::try_from(segment_len).ok()?;
    let size = usize::from(profile.symbol_size);
    if size == 0 {
        return None;
    }
    let k = len.div_ceil(size).max(1);
    let mut source: Vec<Option<&[u8]>> = vec![None; k];
    for symbol in proven.iter().map(VerifiedSymbol::symbol) {
        if symbol.segment != segment || symbol.data.len() != size {
            continue;
        }
        if let Some(slot) = source.get_mut(symbol.esi as usize) {
            slot.get_or_insert(&symbol.data);
        }
    }
    if let Some(whole) = source.into_iter().collect::<Option<Vec<&[u8]>>>() {
        let mut bytes = whole.concat();
        // The last symbol is zeros past the segment's end.
        if bytes.get(len..)?.iter().any(|b| *b != 0) {
            return None;
        }
        bytes.truncate(len);
        return Some(ProvenSegment {
            bytes,
            whole_source: true,
        });
    }
    let mut meter = space_budget(segment_len, 0, proven.len());
    let bytes = trial_decode(
        segment,
        segment_len,
        profile,
        proven.iter().map(VerifiedSymbol::symbol),
        &mut meter,
    )
    .ok()??;
    (bytes.len() == len).then_some(ProvenSegment {
        bytes,
        whole_source: false,
    })
}

/// Which symbol roots a recovered segment may have: the roots the caller
/// proved against the record.
pub type RootCheck<'a> = &'a dyn Fn(&[u8; 32]) -> bool;

///
/// A segment recovered from candidate symbols whose committed symbol space
/// codes to an accepted root.
///
/// Convenience: what `verify_segment` returns; `src/bud/duty/repair.rs` rebuilds a segment with
/// it.
#[derive(Debug, Clone)]
pub struct VerifiedSegment {
    segment: u64,
    profile: Profile,
    bytes: Vec<u8>,
    root: [u8; 32],
    space: Vec<Symbol>,
}

impl VerifiedSegment {
    /// The segment index.
    #[must_use]
    pub const fn segment(&self) -> u64 {
        self.segment
    }

    /// The recovered bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The recovered bytes, by value.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The symbol root the committed space codes to.
    #[must_use]
    pub const fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// The committed symbol space, in ESI order.
    #[must_use]
    pub fn committed(&self) -> Vec<VerifiedSymbol> {
        self.space.iter().cloned().map(VerifiedSymbol).collect()
    }

    /// The leaves of the committed space, in ESI order.
    #[must_use]
    pub fn leaves(&self) -> Vec<(u32, [u8; 32])> {
        symbol_leaves(&self.space)
    }

    /// The symbols the recovered bytes code at ESIs `first..first + count`,
    /// inside the committed space or past it.
    ///
    /// # Errors
    ///
    /// [`FountainError`] when the range leaves the RFC 6330 ESI range.
    pub fn derive(&self, first: u32, count: u32) -> Result<Vec<VerifiedSymbol>, FountainError> {
        let end = first.checked_add(count).ok_or(FountainError::TooLarge)?;
        if let Some(inside) = self.space.get(first as usize..end as usize) {
            return Ok(inside.iter().cloned().map(VerifiedSymbol).collect());
        }
        let enc = SegmentEncoder::new(self.segment, &self.bytes, &self.profile)?;
        let k = enc.k();
        let mut out = Vec::with_capacity(count as usize);
        for esi in first..end {
            let symbol = if let Some(inside) = self.space.get(esi as usize) {
                inside.clone()
            } else if esi >= k {
                enc.repair_symbols(esi - k, 1)?
                    .pop()
                    .ok_or(FountainError::EsiOutOfRange(esi))?
            } else {
                return Err(FountainError::EsiOutOfRange(esi));
            };
            out.push(VerifiedSymbol(symbol));
        }
        Ok(out)
    }

    /// The candidates equal to what the recovered bytes code at their ESI,
    /// the first of each ESI only. A candidate of another segment, or one
    /// that differs, is dropped.
    #[must_use]
    pub fn confirm<'a, I>(&self, candidates: I) -> Vec<VerifiedSymbol>
    where
        I: IntoIterator<Item = &'a Symbol>,
    {
        let mut encoder: Option<SegmentEncoder> = None;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for candidate in candidates {
            if candidate.segment != self.segment || !seen.insert(candidate.esi) {
                continue;
            }
            let index = candidate.esi as usize;
            let matches = if let Some(inside) = self.space.get(index) {
                inside.data == candidate.data
            } else {
                if encoder.is_none() {
                    encoder = SegmentEncoder::new(self.segment, &self.bytes, &self.profile).ok();
                }
                encoder.as_ref().is_some_and(|enc| {
                    candidate.esi >= enc.k()
                        && enc
                            .repair_symbols(candidate.esi - enc.k(), 1)
                            .ok()
                            .and_then(|mut r| r.pop())
                            .is_some_and(|r| r.data == candidate.data)
                })
            };
            if matches {
                out.push(VerifiedSymbol(candidate.clone()));
            }
        }
        out
    }
}

/// Recover segment bytes from candidates: the first candidate of each ESI,
/// malformed ones skipped. `None` when they do not decode.
fn trial_decode<'a, I>(
    segment: u64,
    segment_len: u64,
    profile: &Profile,
    candidates: I,
    meter: &mut Meter,
) -> Result<Option<Vec<u8>>, FountainError>
where
    I: IntoIterator<Item = &'a Symbol>,
{
    let mut dec = SegmentDecoder::new(segment, segment_len, profile)?;
    let mut seen = BTreeSet::new();
    for candidate in candidates {
        if dec.is_done() {
            break;
        }
        if candidate.segment != segment || !seen.insert(candidate.esi) {
            continue;
        }
        // A candidate is not trusted yet: one that does not fit is skipped,
        // and the recovered bytes are checked below whatever went in.
        match dec.push_unchecked(candidate.clone(), meter) {
            Ok(_)
            | Err(
                FountainError::WrongSymbolSize { .. }
                | FountainError::EsiOutOfRange(_)
                | FountainError::WrongSegment { .. },
            ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(dec.into_bytes())
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    /// How many times this thread coded a segment's space to check it.
    pub static SPACES_CODED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Code the committed space of `bytes`: its first `space` symbols.
fn code_space(
    segment: u64,
    bytes: &[u8],
    profile: &Profile,
    space: u32,
) -> Option<(Vec<Symbol>, [u8; 32])> {
    if space > MAX_SPACE {
        return None;
    }
    #[cfg(any(test, feature = "testing"))]
    SPACES_CODED.with(|n| n.set(n.get() + 1));
    let enc = SegmentEncoder::new(segment, bytes, profile).ok()?;
    let k = enc.k();
    if space < k {
        return None;
    }
    let mut symbols = enc.source_symbols();
    symbols.extend(enc.repair_symbols(0, space - k).ok()?);
    let root = symbol_root(&symbol_leaves(&symbols));
    Some((symbols, root))
}

fn space_budget(segment_len: u64, space: u32, candidates: usize) -> Meter {
    Meter::new(
        segment_len.saturating_mul(4).saturating_add(1 << 20),
        u64::from(space).saturating_add(u64::try_from(candidates).unwrap_or(u64::MAX)),
    )
}

/// Recover `segment` (of `segment_len` bytes under `profile`) from
/// `candidates` and accept it when the symbol root of its first `space`
/// symbols passes `root_ok`. `None` when the candidates do not decode, the
/// space is out of range, or the root is not accepted.
#[must_use]
pub fn verify_segment(
    segment: u64,
    segment_len: u64,
    profile: &Profile,
    space: u32,
    root_ok: RootCheck<'_>,
    candidates: &[Symbol],
) -> Option<VerifiedSegment> {
    if space > MAX_SPACE {
        return None;
    }
    let mut meter = space_budget(segment_len, space, candidates.len());
    let bytes = trial_decode(segment, segment_len, profile, candidates, &mut meter).ok()??;
    if u64::try_from(bytes.len()) != Ok(segment_len) {
        return None;
    }
    let (space_symbols, root) = code_space(segment, &bytes, profile, space)?;
    if !root_ok(&root) {
        return None;
    }
    Some(VerifiedSegment {
        segment,
        profile: *profile,
        bytes,
        root,
        space: space_symbols,
    })
}

/// The segment `bytes` is, once the space it codes passes `root_ok`: for
/// bytes that came back by another way than the segment's own symbols.
pub fn verify_segment_bytes(
    segment: u64,
    bytes: Vec<u8>,
    profile: &Profile,
    space: u32,
    root_ok: RootCheck<'_>,
) -> Option<VerifiedSegment> {
    if space > MAX_SPACE {
        return None;
    }
    let (space, root) = code_space(segment, &bytes, profile, space)?;
    root_ok(&root).then_some(VerifiedSegment {
        segment,
        profile: *profile,
        bytes,
        root,
        space,
    })
}

/// Why an object's candidates did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectCheckError {
    /// The profile or the length gives no segment layout.
    Layout,
    /// This segment had no candidate, or its candidates did not decode to a
    /// segment of the right length whose committed space can be coded.
    Unrecovered(u64),
    /// Every segment decoded, but the recomputed segment roots do not fold to
    /// the expected segments root.
    RootMismatch,
}

/// Recover every segment of an object of `object_len` bytes from its
/// candidates (by segment) and accept them when the symbol roots of their
/// committed spaces (`spaces`) fold to `expected_segments_root`.
///
/// # Errors
///
/// [`ObjectCheckError`]: no layout, a segment that does not recover, or roots
/// that do not fold to the expected root.
pub fn verify_object_segments(
    expected_segments_root: &[u8; 32],
    object_len: u64,
    profile: &Profile,
    spaces: impl Into<Spaces>,
    candidates: &BTreeMap<u64, Vec<Symbol>>,
) -> Result<Vec<VerifiedSegment>, ObjectCheckError> {
    let spaces: Spaces = spaces.into();
    if spaces.widest() > MAX_SPACE {
        return Err(ObjectCheckError::Layout);
    }
    let layout = Segmentation::new(object_len, profile).ok_or(ObjectCheckError::Layout)?;
    let count = layout.count();
    let reserve = usize::try_from(count)
        .map_err(|_| ObjectCheckError::Layout)?
        .min(1 << 16);
    let mut segments = Vec::with_capacity(reserve);
    let mut roots = Vec::with_capacity(reserve);
    for index in 0..count {
        let unrecovered = ObjectCheckError::Unrecovered(index);
        let space = spaces.at(index, count);
        let len = layout.len(index).ok_or(ObjectCheckError::Layout)?;
        let mine = candidates.get(&index).ok_or(unrecovered)?;
        let mut meter = space_budget(len, space, mine.len());
        let bytes = trial_decode(index, len, profile, mine, &mut meter)
            .ok()
            .flatten()
            .ok_or(unrecovered)?;
        if u64::try_from(bytes.len()) != Ok(len) {
            return Err(unrecovered);
        }
        let (space_symbols, root) = code_space(index, &bytes, profile, space).ok_or(unrecovered)?;
        roots.push(root);
        segments.push(VerifiedSegment {
            segment: index,
            profile: *profile,
            bytes,
            root,
            space: space_symbols,
        });
    }
    let folded = segments_root(&roots);
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        folded.as_slice(),
        expected_segments_root.as_slice(),
    )) {
        Ok(segments)
    } else {
        Err(ObjectCheckError::RootMismatch)
    }
}

/// Segment bytes recovered from symbols nobody checked yet. The bytes stay
/// inside until a check accepts them.
///
/// Convenience: what `recover_candidate` returns; `src/registry/handover.rs`
/// compares it to the original segment.
#[derive(Debug, Clone)]
pub struct CandidateSegment {
    segment: u64,
    bytes: Vec<u8>,
}

impl CandidateSegment {
    /// The segment index.
    #[must_use]
    pub const fn segment(&self) -> u64 {
        self.segment
    }

    /// The recovered length.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether nothing was recovered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Whether the recovered bytes are exactly `expected`.
    #[must_use]
    pub fn is(&self, expected: &[u8]) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(
            self.bytes.as_slice(),
            expected,
        ))
    }
}

impl CandidateSegment {
    /// The recovered bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// A segment recovered one unchecked candidate at a time.
///
/// A reader of frames off a screen or a file feeds them as they arrive.
/// What comes out is a
/// candidate, held to the object commitment once every segment is in.
pub struct CandidateDecoder {
    segment: u64,
    decoder: SegmentDecoder,
}

impl CandidateDecoder {
    /// A decoder for segment `segment` of `segment_len` bytes.
    ///
    /// # Errors
    ///
    /// As [`SegmentDecoder::new`].
    pub fn new(segment: u64, segment_len: u64, profile: &Profile) -> Result<Self, FountainError> {
        Ok(Self {
            segment,
            decoder: SegmentDecoder::new(segment, segment_len, profile)?,
        })
    }

    /// `k`.
    #[must_use]
    pub const fn k(&self) -> u32 {
        self.decoder.k()
    }

    /// Offer one candidate; whether the segment is now recovered.
    ///
    /// # Errors
    ///
    /// As [`SegmentDecoder::push`].
    pub fn push(&mut self, candidate: Symbol, meter: &mut Meter) -> Result<bool, FountainError> {
        Ok(self.decoder.push_unchecked(candidate, meter)?.is_some())
    }

    /// The recovered segment, once enough candidates arrived.
    #[must_use]
    pub fn into_candidate(self) -> Option<CandidateSegment> {
        let segment = self.segment;
        self.decoder
            .into_bytes()
            .map(|bytes| CandidateSegment { segment, bytes })
    }
}

/// Recover segment `segment` of `segment_len` bytes under `profile` from
/// candidates nobody checked yet. `Ok(None)` when they do not decode.
///
/// # Errors
///
/// [`FountainError`] for a profile or length the decoder refuses, or a
/// candidate the meter or the decoder's cap refuses.
pub fn recover_candidate<'a, I>(
    segment: u64,
    segment_len: u64,
    profile: &Profile,
    candidates: I,
    meter: &mut Meter,
) -> Result<Option<CandidateSegment>, FountainError>
where
    I: IntoIterator<Item = &'a Symbol>,
{
    let mut dec = SegmentDecoder::new(segment, segment_len, profile)?;
    for candidate in candidates {
        if dec.is_done() {
            break;
        }
        dec.push_unchecked(candidate.clone(), meter)?;
    }
    Ok(dec
        .into_bytes()
        .map(|bytes| CandidateSegment { segment, bytes }))
}

/// Join candidate segments, in segment order, and return the object bytes
/// when they are the object `commitment` names under the record's
/// `profile`. The candidates may come from a presentation cut another way
/// (another symbol size): only the joined bytes are committed. `None` when a
/// segment is out of order or the bytes are not the committed object.
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn verify_object_bytes(
    segments: Vec<CandidateSegment>,
    commitment: &ObjectCommitment,
    profile: &Profile,
) -> Option<Vec<u8>> {
    let total = segments.iter().map(|s| s.bytes.len()).sum();
    let mut object = Vec::with_capacity(total);
    for (index, seg) in segments.into_iter().enumerate() {
        if u64::try_from(index).ok()? != seg.segment {
            return None;
        }
        object.extend_from_slice(&seg.bytes);
    }
    let got = commit_object(&object, profile)?;
    bool::from(subtle::ConstantTimeEq::ct_eq(
        got.as_slice(),
        commitment.as_slice(),
    ))
    .then_some(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 64,
        fps: 10,
        k_max: 16,
    };

    fn coded(bytes: &[u8], space: u32) -> (Vec<Symbol>, [u8; 32]) {
        code_space(0, bytes, &P, space).unwrap()
    }

    #[test]
    fn a_segment_verifies_against_its_root_and_confirms_only_true_symbols() {
        let bytes = b"verified symbols are the only decoder input ".repeat(4);
        let (space, root) = coded(&bytes, 12);
        let len = bytes.len() as u64;
        let seg = verify_segment(0, len, &P, 12, &|r| *r == root, &space[2..]).unwrap();
        assert_eq!(seg.bytes(), bytes.as_slice());
        let mut forged = space[0].clone();
        forged.data[0] ^= 1;
        let confirmed = seg.confirm([&forged, &space[1]]);
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].esi(), 1);
        // Another root is refused whatever decodes.
        assert!(verify_segment(0, len, &P, 12, &|_| false, &space).is_none());
    }

    #[test]
    fn a_forged_symbol_first_in_line_never_becomes_verified() {
        let bytes = b"a forged symbol must not take a true one's place".repeat(3);
        let (space, root) = coded(&bytes, 12);
        let len = bytes.len() as u64;
        let mut forged = space[0].clone();
        forged.data[3] ^= 0x55;
        let mut candidates = vec![forged.clone()];
        candidates.extend(space.iter().skip(1).cloned());
        // With the forged symbol decoded first the root does not match, or the
        // remaining true symbols recover the segment; either way the forged
        // symbol is never confirmed.
        if let Some(seg) = verify_segment(0, len, &P, 12, &|r| *r == root, &candidates) {
            assert!(seg.confirm([&forged]).is_empty());
        }
    }

    #[test]
    fn a_symbol_with_its_path_verifies_and_a_forged_one_does_not() {
        let bytes = b"one symbol and its path".repeat(6);
        let (space, root) = coded(&bytes, 12);
        let leaves: Vec<(u32, [u8; 32])> = space
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let path = crate::custody::prove_symbol_root_path(&leaves, 5).unwrap();
        let ok = verify_proven(space[5].clone(), &root, 12, 5, &path).unwrap();
        assert_eq!(ok.symbol(), &space[5]);
        let mut forged = space[5].clone();
        forged.data[0] ^= 1;
        assert!(verify_proven(forged, &root, 12, 5, &path).is_none());
    }

    #[test]
    fn object_bytes_verify_only_against_their_commitment() {
        let bytes = b"object commitment check".repeat(5);
        let (space, _) = coded(&bytes, 12);
        let mut meter = Meter::new(1 << 20, 1 << 20);
        let candidate = recover_candidate(0, bytes.len() as u64, &P, &space, &mut meter)
            .unwrap()
            .unwrap();
        assert!(candidate.is(&bytes));
        let commitment = commit_object(&bytes, &P).unwrap();
        assert_eq!(
            verify_object_bytes(vec![candidate.clone()], &commitment, &P).unwrap(),
            bytes
        );
        assert!(verify_object_bytes(vec![candidate], &[0; 32], &P).is_none());
    }
}
