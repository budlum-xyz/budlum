//! B.U.D. objects labelled as AI datasets.
//!
//! Binds AI-dataset metadata to a registered B.U.D. object: a training corpus
//! or an inference cache. This completes the data side of the closed-circuit
//! principle: the AI inference layer only reads data from B.U.D. that is
//! labelled as an AI dataset.

use crate::storage::bud3::ContentId;

use super::{AiDatasetKind, AiDatasetMetadata};

/// A B.U.D. object labelled as an AI dataset.
#[derive(Clone, Debug)]
pub struct AiDatasetObject {
    /// The content id of the registered B.U.D. object.
    pub object: ContentId,
    /// The AI dataset metadata: kind, model target and sample count.
    pub ai_metadata: AiDatasetMetadata,
}

impl AiDatasetObject {
    /// Binds AI metadata to a B.U.D. object.
    #[must_use]
    pub const fn new(object: ContentId, ai_metadata: AiDatasetMetadata) -> Self {
        Self {
            object,
            ai_metadata,
        }
    }

    /// Is this a training corpus?
    #[must_use]
    pub fn is_training_corpus(&self) -> bool {
        self.ai_metadata.kind == AiDatasetKind::TrainingCorpus
    }

    /// Is this an inference cache?
    #[must_use]
    pub fn is_inference_cache(&self) -> bool {
        self.ai_metadata.kind == AiDatasetKind::InferenceCache
    }
}
