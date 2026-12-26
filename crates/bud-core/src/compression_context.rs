//! Shared dictionaries: how a class of small public objects gets one.
//!
//! A shared dictionary is a public B.U.D. object whose content is a zstd
//! dictionary. A small object of its kind codes against it with codec 12
//! (`CODEC_LZ_CONTEXT`) and names it as its base, so the registry keeps the
//! dictionary the way it keeps any base: it lives at least as long as its
//! dependents, takes a bounded number of them and retires through a
//! successor. A dictionary is the uploader's object and is paid like any
//! other: there is no pool and no separate fee.
//!
//! A class's corpus is the set of public objects its dictionary is trained
//! from. The manifest commits to the corpus and to the trained bytes; a new
//! generation is trained when corpus objects burn or join, and an object
//! coded against an older generation keeps that dictionary as its base.
//! Sealed content never enters a corpus and never codes against a
//! dictionary.
//!
//! `bud storage dictionary` (`src/bin/support/storage_cli.rs`) trains a class dictionary from files
//! through [`ContextState`]; `bud storage put --dictionary` codes an upload
//! against a published one through the derived upload path.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

#[cfg(any(test, feature = "testing"))]
use super::bof1::CodecId;
use super::content_id::{ContentId, ContentIdKind};

/// Codec id 12: zstd against a shared dictionary named as the base.
#[cfg(any(test, feature = "testing"))]
const CODEC_LZ_CONTEXT: CodecId = bud_codec::codecs::SHARED_DICTIONARY;

/// Domain tag committing a [`ContextManifest`].
const CONTEXT_MANIFEST_TAG: &[u8] = b"BDLM_BUD_CONTEXT_MANIFEST_V2";

/// The largest dictionary a corpus trains: the most codec 12 codes against.
const MAX_CONTEXT_DICTIONARY_BYTES: usize = bud_codec::codecs::SHARED_DICTIONARY_MAX_BYTES;

/// Why a shared-dictionary operation failed.
///
/// Convenience: the error of `register_corpus_candidate` and `rotate_context`, which
/// `src/bin/support/storage_cli.rs` calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextError {
    /// Sealed content never enters a corpus.
    SealedContentRefused,
    /// The bytes do not match the content id they came with.
    ContentMismatch,
    /// The corpus is too small to train a dictionary on.
    Training(String),
    /// The codec refused the content or the payload.
    Codec(String),
    /// The class has no trained dictionary yet.
    NoActiveManifest,
}

/// One public corpus object a class dictionary is trained from.
///
/// Convenience: the value of the public `corpus` map, which `register_corpus_candidate` fills
/// from `src/bin/support/storage_cli.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusEntry {
    /// Public content id of the object.
    pub content_id: ContentId,
    /// Content class label (for example `"application/json"`).
    pub content_class: String,
    /// The object's content, a training sample.
    pub sample_bytes: Vec<u8>,
    /// Set when the object is burned; it leaves on the next generation.
    pub burned: bool,
}

/// One generation of a class dictionary: the corpus it was trained from and
/// the trained bytes, which are published as a public object.
///
/// Convenience: what `rotate_context` returns; `src/bin/support/storage_cli.rs` rotates class
/// dictionaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextManifest {
    /// Generation, from 1.
    pub generation: u64,
    /// The class the dictionary serves.
    pub content_class: String,
    /// The corpus, sorted by content id.
    pub corpus_ids: Vec<ContentId>,
    /// SHA-256 over the generation, the class, the corpus and the dictionary.
    pub manifest_digest: [u8; 32],
    /// The trained zstd dictionary: the content of the dictionary object.
    pub dictionary: Vec<u8>,
}

impl ContextManifest {
    /// Train generation `generation` of `content_class` from the live
    /// entries of that class among `entries`, into at most `max_bytes`
    /// (capped at `MAX_CONTEXT_DICTIONARY_BYTES`). The same corpus always
    /// trains the same dictionary.
    ///
    /// # Errors
    ///
    /// [`ContextError::SealedContentRefused`] for a sealed entry and
    /// [`ContextError::Training`] when the corpus is too small to train on.
    pub fn build(
        generation: u64,
        content_class: &str,
        entries: &[&CorpusEntry],
        max_bytes: usize,
    ) -> Result<Self, ContextError> {
        let mut live: Vec<&CorpusEntry> = entries
            .iter()
            .copied()
            .filter(|e| !e.burned && e.content_class == content_class)
            .collect();
        if live
            .iter()
            .any(|e| e.content_id.kind != ContentIdKind::Public)
        {
            return Err(ContextError::SealedContentRefused);
        }
        live.sort_by_key(|e| e.content_id);
        live.dedup_by_key(|e| e.content_id);
        let samples: Vec<&[u8]> = live.iter().map(|e| e.sample_bytes.as_slice()).collect();
        let dictionary = bud_codec::codecs::train_shared_dictionary(
            &samples,
            max_bytes.min(MAX_CONTEXT_DICTIONARY_BYTES),
        )
        .map_err(|e| ContextError::Training(format!("{e:?}")))?;
        let corpus_ids: Vec<ContentId> = live.iter().map(|e| e.content_id).collect();
        let manifest_digest = manifest_digest(generation, content_class, &corpus_ids, &dictionary);
        Ok(Self {
            generation,
            content_class: content_class.to_owned(),
            corpus_ids,
            manifest_digest,
            dictionary,
        })
    }

    /// The content id the dictionary is published under: the base an
    /// object coded against this generation names.
    #[must_use]
    #[cfg(any(test, feature = "testing"))]
    pub fn dictionary_id(&self) -> ContentId {
        ContentId::public(&self.dictionary)
    }
}

fn manifest_digest(
    generation: u64,
    content_class: &str,
    corpus_ids: &[ContentId],
    dictionary: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CONTEXT_MANIFEST_TAG);
    h.update(generation.to_le_bytes());
    h.update((content_class.len() as u64).to_le_bytes());
    h.update(content_class.as_bytes());
    h.update((corpus_ids.len() as u64).to_le_bytes());
    for cid in corpus_ids {
        h.update(cid.digest);
        h.update(cid.len.to_le_bytes());
    }
    h.update((dictionary.len() as u64).to_le_bytes());
    h.update(dictionary);
    h.finalize().into()
}

/// Code public `content` against `ctx`'s dictionary: the codec 12 payload
/// an object carries when it names the dictionary object as its base.
///
/// # Errors
///
/// [`ContextError::Codec`] when the codec refuses the content.
#[cfg(any(test, feature = "testing"))]
pub fn encode_with_context(content: &[u8], ctx: &ContextManifest) -> Result<Vec<u8>, ContextError> {
    bud_codec::encode_with_base(CODEC_LZ_CONTEXT, content, &ctx.dictionary)
        .map_err(|e| ContextError::Codec(format!("{e:?}")))
}

/// Decode a codec 12 `payload` against `ctx`'s dictionary to exactly
/// `content_len` bytes.
///
/// # Errors
///
/// [`ContextError::Codec`] for a payload this dictionary does not open or a
/// length mismatch.
#[cfg(any(test, feature = "testing"))]
pub fn decode_with_context(
    payload: &[u8],
    ctx: &ContextManifest,
    content_len: u64,
) -> Result<Vec<u8>, ContextError> {
    bud_codec::decode_with_base(CODEC_LZ_CONTEXT, payload, &ctx.dictionary, content_len)
        .map_err(|e| ContextError::Codec(format!("{e:?}")))
}

/// The corpora and the current generation of each class.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextState {
    /// Corpus objects by public content id.
    pub corpus: BTreeMap<ContentId, CorpusEntry>,
    /// The current generation of each class.
    pub manifests: BTreeMap<String, ContextManifest>,
}

impl ContextState {
    /// Add public content to `content_class`'s corpus.
    ///
    /// # Errors
    ///
    /// [`ContextError::SealedContentRefused`] for a sealed id and
    /// [`ContextError::ContentMismatch`] when `plaintext` is not its content.
    pub fn register_corpus_candidate(
        &mut self,
        content_id: ContentId,
        content_class: &str,
        plaintext: &[u8],
    ) -> Result<(), ContextError> {
        if content_id.kind != ContentIdKind::Public {
            return Err(ContextError::SealedContentRefused);
        }
        if !content_id.matches_public(plaintext) {
            return Err(ContextError::ContentMismatch);
        }
        self.corpus.insert(
            content_id,
            CorpusEntry {
                content_id,
                content_class: content_class.to_owned(),
                sample_bytes: plaintext.to_vec(),
                burned: false,
            },
        );
        Ok(())
    }

    /// Mark a burned corpus object: the next generation leaves it out.
    #[cfg(any(test, feature = "testing"))]
    pub fn evict_burned_corpus(&mut self, content_id: &ContentId) -> bool {
        self.corpus.get_mut(content_id).is_some_and(|entry| {
            entry.burned = true;
            true
        })
    }

    /// Train the next generation of `content_class` into at most
    /// `max_bytes`, dropping its burned corpus objects.
    ///
    /// # Errors
    ///
    /// As [`ContextManifest::build`].
    pub fn rotate_context(
        &mut self,
        content_class: &str,
        max_bytes: usize,
    ) -> Result<ContextManifest, ContextError> {
        let generation = self
            .manifests
            .get(content_class)
            .map_or(1, |m| m.generation.saturating_add(1));
        let candidates: Vec<&CorpusEntry> = self.corpus.values().collect();
        let manifest = ContextManifest::build(generation, content_class, &candidates, max_bytes)?;
        self.corpus
            .retain(|_, entry| !(entry.burned && entry.content_class == content_class));
        self.manifests
            .insert(content_class.to_owned(), manifest.clone());
        Ok(manifest)
    }

    /// The current generation of `content_class`.
    ///
    /// # Errors
    ///
    /// [`ContextError::NoActiveManifest`] before the class is trained.
    pub fn active(&self, content_class: &str) -> Result<&ContextManifest, ContextError> {
        self.manifests
            .get(content_class)
            .ok_or(ContextError::NoActiveManifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content_id::ContentKey;

    const CLASS: &str = "application/json";

    fn post(i: u32) -> Vec<u8> {
        let topics = ["rain", "sun", "code", "music"];
        format!(
            "{{\"schema\":\"budlum.social.post.v1\",\"kind\":\"post\",\"id\":{i},\"author\":\"user{}\",\"visibility\":\"public\",\"lang\":\"en\",\"text\":\"note number {} about {}\"}}",
            i % 17,
            i * 7,
            topics[(i % 4) as usize]
        )
        .into_bytes()
    }

    fn state_with(range: std::ops::Range<u32>) -> ContextState {
        let mut state = ContextState::default();
        for i in range {
            let bytes = post(i);
            state
                .register_corpus_candidate(ContentId::public(&bytes), CLASS, &bytes)
                .unwrap();
        }
        state
    }

    #[test]
    fn compression_context_is_open_on_testnet() {
        assert!(super::super::bof1::codec_is_open_on_testnet(
            CODEC_LZ_CONTEXT
        ));
        let mut state = state_with(0..400);
        let manifest = state.rotate_context(CLASS, 4096).unwrap();
        assert_eq!(manifest.generation, 1);
        assert!(bud_codec::codecs::is_shared_dictionary(
            &manifest.dictionary
        ));
        let fresh = post(9001);
        let coded = encode_with_context(&fresh, &manifest).unwrap();
        assert!(coded.len() * 2 < bud_codec::select(&fresh).payload.len());
        assert_eq!(
            decode_with_context(&coded, &manifest, fresh.len() as u64).unwrap(),
            fresh
        );
        // Sealed content never enters a corpus.
        let sealed = ContentId::sealed(&ContentKey([7u8; 32]), b"secret");
        assert_eq!(
            state.register_corpus_candidate(sealed, CLASS, b"secret"),
            Err(ContextError::SealedContentRefused)
        );
    }

    #[test]
    fn bud_context_codec_vectors() {
        let state = state_with(0..400);
        let entries: Vec<&CorpusEntry> = state.corpus.values().collect();
        let first = ContextManifest::build(1, CLASS, &entries, 4096).unwrap();
        // The same corpus trains the same dictionary, in any order.
        let mut reversed = entries.clone();
        reversed.reverse();
        let again = ContextManifest::build(1, CLASS, &reversed, 4096).unwrap();
        assert_eq!(first, again);
        assert_eq!(first.corpus_ids.len(), 400);
        assert!(first.dictionary.len() <= 4096);
        // Another class trains nothing from these entries, and a corpus too
        // small to train on is refused.
        assert!(ContextManifest::build(1, "text/plain", &entries, 4096).is_err());
        assert!(matches!(
            ContextManifest::build(1, CLASS, &entries[..1], 4096),
            Err(ContextError::Training(_))
        ));
        // The digest commits to the generation.
        let second = ContextManifest::build(2, CLASS, &entries, 4096).unwrap();
        assert_ne!(first.manifest_digest, second.manifest_digest);
        assert_eq!(first.dictionary, second.dictionary);
        // A payload opens only against its own dictionary.
        let other_state = state_with(1000..1300);
        let other_entries: Vec<&CorpusEntry> = other_state.corpus.values().collect();
        let other = ContextManifest::build(1, CLASS, &other_entries, 2048).unwrap();
        let fresh = post(4242);
        let coded = encode_with_context(&fresh, &first).unwrap();
        assert!(decode_with_context(&coded, &other, fresh.len() as u64).is_err());
    }

    #[test]
    fn bud_context_rotation_keeps_content_id() {
        let mut state = state_with(0..300);
        let gen1 = state.rotate_context(CLASS, 4096).unwrap();
        let object = post(5000);
        let id = ContentId::public(&object);
        let under_gen1 = encode_with_context(&object, &gen1).unwrap();

        for i in 300..600 {
            let bytes = post(i);
            state
                .register_corpus_candidate(ContentId::public(&bytes), CLASS, &bytes)
                .unwrap();
        }
        let gen2 = state.rotate_context(CLASS, 4096).unwrap();
        assert_eq!(gen2.generation, 2);
        assert_eq!(state.active(CLASS).unwrap(), &gen2);
        assert_ne!(gen1.dictionary_id(), gen2.dictionary_id());
        // The object keeps its content id whichever generation it codes
        // against: the old dictionary still opens what was coded under it.
        let back = decode_with_context(&under_gen1, &gen1, id.len).unwrap();
        let under_gen2 = encode_with_context(&back, &gen2).unwrap();
        let again = decode_with_context(&under_gen2, &gen2, id.len).unwrap();
        assert_eq!(ContentId::public(&again), id);
    }

    #[test]
    fn bud_context_burned_corpus_leaves() {
        let mut state = state_with(0..300);
        let burned = ContentId::public(&post(7));
        let kept = ContentId::public(&post(8));
        let gen1 = state.rotate_context(CLASS, 4096).unwrap();
        assert!(gen1.corpus_ids.contains(&burned));

        assert!(state.evict_burned_corpus(&burned));
        assert!(!state.evict_burned_corpus(&ContentId::public(b"never registered")));
        let gen2 = state.rotate_context(CLASS, 4096).unwrap();
        assert!(!gen2.corpus_ids.contains(&burned));
        assert!(gen2.corpus_ids.contains(&kept));
        assert!(!state.corpus.contains_key(&burned));
        assert_eq!(
            ContextState::default().active(CLASS),
            Err(ContextError::NoActiveManifest)
        );
    }
}
