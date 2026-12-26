//! The A0 codec register: one frozen row per codec id.
//!
//! A registered id is never removed and its meaning never changes. The row is
//! the meaning: which transform, split rule and entropy coder the id names,
//! what content it applies to, which speed class the reference client must
//! reach on one core, and whether the codec is open.
//!
//! [`CodecState::Open`] means the decoder lives in this crate, or, for codec 29
//! alone, in `bud-qrv`, which a node never links: every payload a past encoder
//! wrote decodes the same way forever. [`CodecState::Closed`]
//! means the definition is frozen without an active decoder: it is refused and
//! never selected. [`CodecState::Reserved`] marks an id that is not valid: the
//! never-assigned id 9, and every id whose name promised an algorithm the
//! crate did not implement. A reserved id can open later, with the algorithm
//! its name describes and vectors from an independent implementation.

use crate::CodecId;

#[path = "shared_context.rs"]
pub mod shared_context;

/// The state of a codec id in the register.
///
/// Convenience: the type of a [`CodecEntry`] field; `src/bud/registry.rs` reads
/// entries through `entry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecState {
    /// The decoder is written and tested: in this crate, or for codec 29 in
    /// `bud-qrv`.
    Open,
    /// The definition is frozen, the decoder is not available. Refused.
    Closed,
    /// Never valid.
    Reserved,
}

/// The speed class a codec must reach on one core of the reference client.
///
/// Convenience: the type of a [`CodecEntry`] field; `src/bud/registry.rs` reads
/// entries through `entry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speed {
    /// At least 50 MB/s.
    High,
    /// At least 5 MB/s.
    Medium,
    /// At least 0.5 MB/s.
    Slow,
}

/// This type is exposed for callers of `entry` and readers of `REGISTER`, which carry it.
///
/// One frozen row of the register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecEntry {
    /// The codec id.
    pub id: CodecId,
    /// The frozen name of the codec.
    pub name: &'static str,
    /// The content the codec applies to.
    pub applies_to: &'static str,
    /// The speed class. [`None`] only for the reserved id.
    pub speed: Option<Speed>,
    /// Whether the codec is open.
    pub state: CodecState,
}

/// The register, in id order. A format-specific id (14 to 26) stays
/// reserved until it has a specification, vectors from an independent
/// implementation and a round-trip fuzz target; a name always describes the
/// bit stream the id decodes.
const ROWS: [CodecEntry; 30] = [
    CodecEntry {
        id: 0,
        name: "raw",
        applies_to: "every content; always a candidate",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 1,
        name: "zstd (level 19, long distance matching, fixed 8 MiB window)",
        applies_to: "general content",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 2,
        name: "reserved: LZMA2 (xz), until a real xz stream passes vectors from an independent implementation",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 3,
        name: "dictionary zstd: the frozen small-text class dictionary v1",
        applies_to: "text, code and JSON objects up to 16 KiB",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 4,
        name: "line columnar transpose and zstd",
        applies_to: "line-oriented records: JSON lines, CSV, logs",
        speed: Some(Speed::Medium),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 5,
        name: "lossless JPEG recompression: Huffman-decoded coefficients, context-modelled range coding, bit-exact rebuild",
        applies_to: "baseline sequential Huffman JPEG, one scan",
        speed: Some(Speed::Medium),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 6,
        name: "preflate and LZMA2",
        applies_to: "content carrying a DEFLATE stream; not selectable until a real implementation lands",
        speed: Some(Speed::Medium),
        state: CodecState::Closed,
    },
    CodecEntry {
        id: 7,
        name: "PCM sample delta (two-byte stride) and zstd",
        applies_to: "16-bit PCM WAV and AIFF",
        speed: Some(Speed::Medium),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 8,
        name: "order-1 adaptive binary range coder",
        applies_to: "text, code, records",
        speed: Some(Speed::Slow),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 9,
        name: "reserved",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 10,
        name: "derivation: one byte range of the base content",
        applies_to: "a region of a base content",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 11,
        name: "version delta: copy and insert operations against the base, zstd",
        applies_to: "against a base: any public base, or the same owner's sealed one",
        speed: Some(Speed::Medium),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 12,
        name: "LZ and context: zstd against a shared dictionary, a trained zstd dictionary published as the public base object",
        applies_to: "small public objects of one kind (posts, JSON records) against their shared dictionary; never sealed content",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 13,
        name: "context machine",
        applies_to: "general content against a committed context state; closed until its activation height",
        speed: Some(Speed::Slow),
        state: CodecState::Closed,
    },
    CodecEntry {
        id: 14,
        name: "reserved: log field columnar",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 15,
        name: "reserved: time series",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 16,
        name: "reserved: append-only log columnar",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 17,
        name: "reserved: pcap field columnar",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 18,
        name: "reserved: page xor delta",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 19,
        name: "reserved: float exponent split",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 20,
        name: "reserved: executable section split",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 21,
        name: "reserved: pdf stream split",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 22,
        name: "reserved: markdown section stream",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 23,
        name: "reserved: genome",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 24,
        name: "reserved: office opc repack",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 25,
        name: "reserved: point cloud",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 26,
        name: "reserved: lossless image",
        applies_to: "no content",
        speed: None,
        state: CodecState::Reserved,
    },
    CodecEntry {
        id: 27,
        name: "block frame: independent blocks of at most 8 MiB, each with its own codec",
        applies_to: "content above one block",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: 28,
        name: "reference map: copies of byte ranges of named bases and coded literals",
        applies_to: "content that repeats bytes of other objects or of itself",
        speed: Some(Speed::High),
        state: CodecState::Open,
    },
    CodecEntry {
        id: crate::QRV,
        name: "B.U.D. QR video (BQV3): scenes as their differences from what both sides hold",
        applies_to: "any content of up to 1 GiB",
        speed: Some(Speed::Slow),
        state: CodecState::Open,
    },
];

/// This static is exposed for the crate's tests in `lib.rs`; it is also the table the `bud_codec_and_replace` gate reads.
///
/// The register, in id order.
pub static REGISTER: [CodecEntry; 30] = ROWS;

/// This constant is exposed for the `bud_codec_decode` fuzz target, which draws ids up to it.
///
/// The largest registered id.
pub const MAX_ID: CodecId = 29;

/// The id that was never a codec. Never valid.
#[cfg(test)]
pub(crate) const RESERVED_ID: CodecId = 9;

/// The state of `id` in a `const` context, or [`None`] past the register.
const fn row_state(id: CodecId) -> Option<CodecState> {
    let mut i = 0;
    while i < ROWS.len() {
        if ROWS[i].id == id {
            return Some(ROWS[i].state);
        }
        i += 1;
    }
    None
}

/// Whether `id` is registered and not reserved. A reserved id is never
/// valid; ids above the register are not registered at all.
#[must_use]
pub const fn is_registered(id: CodecId) -> bool {
    matches!(row_state(id), Some(CodecState::Open | CodecState::Closed))
}

/// Whether `id` is open.
#[must_use]
pub const fn is_open_row(id: CodecId) -> bool {
    matches!(row_state(id), Some(CodecState::Open))
}

/// The row for `id`, if the id is in the register.
#[must_use]
pub fn entry(id: CodecId) -> Option<&'static CodecEntry> {
    REGISTER.iter().find(|row| row.id == id)
}

/// The state of `id`, or [`None`] when the id is not in the register.
#[must_use]
pub fn state_of(id: CodecId) -> Option<CodecState> {
    entry(id).map(|row| row.state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::is_open;

    #[test]
    fn every_id_is_registered_exactly_once() {
        assert_eq!(REGISTER.len(), 30);
        for (index, row) in REGISTER.iter().enumerate() {
            assert_eq!(row.id, index as u16, "row {index} carries another id");
            assert!(!row.name.is_empty());
            assert!(!row.applies_to.is_empty());
        }
    }

    #[test]
    fn names_and_ids_are_unique() {
        for (i, a) in REGISTER.iter().enumerate() {
            for b in REGISTER.iter().skip(i + 1) {
                assert_ne!(a.id, b.id);
                assert_ne!(a.name, b.name);
            }
        }
    }

    #[test]
    fn the_reserved_id_is_never_valid() {
        assert_eq!(state_of(RESERVED_ID), Some(CodecState::Reserved));
        assert!(!is_registered(RESERVED_ID));
        assert!(!is_open(RESERVED_ID));
    }

    #[test]
    fn the_register_matches_the_helper_functions() {
        for id in 0..=MAX_ID {
            let row = entry(id).expect("every id up to the maximum has a row");
            assert_eq!(is_registered(id), row.state != CodecState::Reserved);
            assert_eq!(is_open(id), row.state == CodecState::Open, "id {id}");
        }
        assert!(entry(MAX_ID + 1).is_none());
        assert!(!is_registered(MAX_ID + 1));
    }

    #[test]
    fn expansion_codecs_are_closed_on_testnet() {
        for id in [7, 8] {
            assert!(is_open(id), "codec {id} must remain decodable");
            assert!(
                !crate::is_open_on_testnet(id),
                "expansion codec {id} must be closed at testnet launch"
            );
        }
        for id in [0, 1, 3, 4, 5, 10, 11, 12, 27, 28, 29] {
            assert!(crate::is_open_on_testnet(id), "launch codec {id}");
        }
    }

    /// A name promises a bit stream. The ids whose implementation did not match
    /// their name are reserved, and the format-specific range stays reserved
    /// until each id has a specification and independent vectors.
    #[test]
    fn ids_without_their_named_algorithm_are_not_valid() {
        for id in [2, 9, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26] {
            assert_eq!(state_of(id), Some(CodecState::Reserved), "id {id}");
            assert!(!is_registered(id), "id {id}");
            assert!(!is_open(id), "id {id}");
        }
        for id in [6, 13] {
            assert_eq!(state_of(id), Some(CodecState::Closed), "id {id}");
            assert!(is_registered(id));
            assert!(
                !is_open(id),
                "a closed id has no decoder here and is never selected"
            );
        }
    }

    #[test]
    fn every_open_codec_has_a_decoder() {
        for row in REGISTER.iter().filter(|row| row.state == CodecState::Open) {
            assert!(is_open(row.id), "{} is open without a decoder", row.name);
            assert!(row.speed.is_some());
        }
    }
}
