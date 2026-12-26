//! The zstd encoder, behind one call.
//!
//! Only decoders are frozen, so an encoder may be any that writes zstd. The
//! node and the command line build libzstd (feature `zstd-c`, the default).
//! A browser build turns the feature off and encodes with the pure-Rust fast
//! encoder of `ruzstd`: its frames are larger and every reader decodes them
//! the same way.

use crate::CodecError;

/// Whether the encoder has levels worth trying after its fastest one.
pub(crate) const HAS_LEVELS: bool = cfg!(feature = "zstd-c");

/// What a caller asks of the encoder.
#[derive(Clone, Copy, Default)]
#[cfg_attr(
    not(feature = "zstd-c"),
    allow(dead_code, reason = "the pure-Rust encoder has one setting")
)]
pub(crate) struct Plan<'a> {
    /// The compression level.
    pub level: i32,
    /// The window, the level's own when `None`.
    pub window_log: Option<u32>,
    /// Long distance matching.
    pub long_distance: bool,
    /// Tell the encoder the source length, which lands in the frame.
    pub sized: bool,
    /// A zstd dictionary, whose id the frame names.
    pub dictionary: Option<&'a [u8]>,
}

/// `content` as one zstd frame without a checksum.
#[cfg(feature = "zstd-c")]
pub(crate) fn encode(content: &[u8], plan: Plan<'_>) -> Result<Vec<u8>, CodecError> {
    let failed = |e: std::io::Error| CodecError::Encode(e.to_string());
    let mut enc = match plan.dictionary {
        Some(dictionary) => {
            zstd::stream::Encoder::with_dictionary(Vec::new(), plan.level, dictionary)
        }
        None => zstd::stream::Encoder::new(Vec::new(), plan.level),
    }
    .map_err(failed)?;
    if plan.sized {
        enc.set_pledged_src_size(Some(content.len() as u64))
            .map_err(failed)?;
    }
    if plan.long_distance {
        enc.long_distance_matching(true).map_err(failed)?;
    }
    if let Some(log) = plan.window_log {
        enc.window_log(log).map_err(failed)?;
    }
    enc.include_checksum(false).map_err(failed)?;
    if plan.dictionary.is_some() {
        enc.include_dictid(true).map_err(failed)?;
    }
    std::io::Write::write_all(&mut enc, content).map_err(failed)?;
    enc.finish().map_err(failed)
}

/// `content` as one zstd frame without a checksum, by the pure-Rust encoder:
/// it has one level and no dictionaries.
#[cfg(not(feature = "zstd-c"))]
pub(crate) fn encode(content: &[u8], plan: Plan<'_>) -> Result<Vec<u8>, CodecError> {
    if plan.dictionary.is_some() {
        return Err(CodecError::Encode(String::from(
            "this build codes against no dictionary",
        )));
    }
    Ok(ruzstd::encoding::compress_to_vec(
        content,
        ruzstd::encoding::CompressionLevel::Fastest,
    ))
}

/// A dictionary trained on `samples`.
#[cfg(feature = "zstd-c")]
pub(crate) fn train(samples: &[&[u8]], max_bytes: usize) -> Result<Vec<u8>, CodecError> {
    zstd::dict::from_samples(samples, max_bytes).map_err(|e| CodecError::Encode(e.to_string()))
}

/// The pure-Rust build has no trainer.
#[cfg(not(feature = "zstd-c"))]
pub(crate) fn train(_samples: &[&[u8]], _max_bytes: usize) -> Result<Vec<u8>, CodecError> {
    Err(CodecError::Encode(String::from(
        "this build trains no dictionary",
    )))
}
