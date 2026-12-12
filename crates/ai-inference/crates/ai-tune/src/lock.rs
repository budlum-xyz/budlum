//! The output hash lock: a training output is bound to its manifest digest.
//!
//! The on-chain `register_ai_model(model_hash)` record has to match this
//! digest: an output not derived from the same digest is not accepted.

use ai_core::manifest::LoRaManifest;
use ai_core::model::{Hash32, ModelId};

/// The lock placed on a training output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputLock {
    pub manifest_digest: Hash32,
    pub model_id: ModelId,
}

/// Produces an output lock from a manifest.
#[must_use]
pub fn lock_output(manifest: &LoRaManifest) -> OutputLock {
    OutputLock {
        manifest_digest: manifest.digest(),
        model_id: manifest.base_model,
    }
}

/// Verifies that the lock and the manifest match.
///
/// # Errors
///
/// If the digest or the model_id does not match.
pub fn verify_lock(lock: &OutputLock, manifest: &LoRaManifest) -> Result<(), String> {
    if lock.model_id.0 == [0u8; 32] || manifest.base_model.0 == [0u8; 32] {
        return Err("the output lock base model cannot be all zero".to_string());
    }
    if lock.manifest_digest == [0u8; 32] {
        return Err("the output lock manifest digest cannot be all zero".to_string());
    }
    if lock.manifest_digest == [0u8; 32] {
        return Err("the output lock manifest digest cannot be all zero".to_string());
    }
    if lock.manifest_digest != manifest.digest() {
        return Err("the output lock does not match the manifest digest".to_string());
    }
    if lock.model_id != manifest.base_model {
        return Err("the output lock does not match the base model".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_matches_its_manifest() {
        let m = LoRaManifest::new(ModelId([4; 32]), 16, 32);
        let lock = lock_output(&m);
        assert!(verify_lock(&lock, &m).is_ok());
    }

    #[test]
    fn tampered_manifest_breaks_lock() {
        let m = LoRaManifest::new(ModelId([4; 32]), 16, 32);
        let lock = lock_output(&m);

        let mut tampered = m.clone();
        tampered.rank = 64;
        assert!(verify_lock(&lock, &tampered).is_err());
    }

    /// Swapping the adapter hash or dtype after locking is caught.
    #[test]
    fn swapped_adapter_or_dtype_breaks_lock() {
        let mut m = LoRaManifest::new(ModelId([4; 32]), 16, 32);
        m.adapter_sha256 = Some("ab".repeat(32));
        let lock = lock_output(&m);
        assert!(verify_lock(&lock, &m).is_ok());

        let mut swapped = m.clone();
        swapped.adapter_sha256 = Some("cd".repeat(32));
        assert!(verify_lock(&lock, &swapped).is_err());

        let mut other_dtype = m.clone();
        other_dtype.dtype = ai_core::manifest::AdapterDtype::Fp16;
        assert!(verify_lock(&lock, &other_dtype).is_err());

        let mut zero_digest = lock.clone();
        zero_digest.manifest_digest = [0u8; 32];
        assert!(
            verify_lock(&zero_digest, &m).is_err(),
            "a lock with a zero manifest digest must be refused"
        );
    }

    #[test]
    fn verify_lock_refuses_zero_model_id_or_zero_manifest_digest() {
        let m = LoRaManifest::new(ModelId([0; 32]), 16, 32);
        let lock = lock_output(&m);
        assert!(verify_lock(&lock, &m).is_err());

        let valid_m = LoRaManifest::new(ModelId([4; 32]), 16, 32);
        let zero_digest_lock = OutputLock {
            manifest_digest: [0; 32],
            model_id: ModelId([4; 32]),
        };
        assert!(verify_lock(&zero_digest_lock, &valid_m).is_err());
    }
}
