//! The bridge between a Polen data asset and the bytes behind it.
//!
//! Polen governs *permission*: a `DataAsset` is registered, an `AccessGrant`
//! is issued against a payment, and `validate_ai_read_ref` refuses an AI
//! request whose grant is missing, expired, exhausted or held by someone
//! else. B.U.D. governs *bytes*: an object commitment names segments, operators
//! hold them, and a reader assembles the object from verified symbols.
//!
//! This module ties the two together with one registry, `ProtectedContent`,
//! mapping `manifest_id -> asset_id`. Once a manifest is bound to an asset it
//! can never be declared public, so the same bytes are not sold through Polen
//! and served free from B.U.D. at the same time, and the deduplication path
//! cannot see them. That matters more than it looks: deduplication keys on
//! content, so an attacker who can guess an asset's contents could confirm its
//! existence, or brute-force a missing field, without ever buying it. Those are
//! the confirmation-of-a-file and learn-the-remaining-information attacks, and
//! paid content is exactly the target they are written for.
//!
//! # Why the binding is one-way
//!
//! A manifest can be bound to an asset. It can never be unbound. Unbinding
//! would let an owner take payment, then release the bytes into the public
//! path where they are free and deduplicated, which is the same as not
//! having sold anything. Content that should stop being protected is
//! withdrawn by revoking the `DataAsset`, which stops new grants and leaves
//! the binding intact.
//!
//! # What this deliberately does not do
//!
//! It does not decide who may read. No node asks it before it serves a
//! symbol: an operator serves what it holds to whoever asks. What keeps sold
//! content closed is that it is sealed on the client, and the grant row is what
//! hands a buyer the key. The chain refuses an AI request without a live grant
//! (`validate_ai_read_ref`); that is a rule for requests, not for bytes.

use crate::bud::ContentId;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::data_market::AssetId;
use std::collections::BTreeMap;

/// This type is exposed for the callers of `ProtectedContent::bind`.
///
/// Why a binding, or a public declaration, was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentGateError {
    /// The manifest is already bound to a different asset.
    ///
    /// Rebinding would let a second owner claim bytes a first owner is
    /// already selling.
    AlreadyBound {
        manifest_id: ContentId,
        bound_to: AssetId,
    },
    /// Someone tried to declare protected content public.
    ///
    /// Refused because the public class is the one deduplication reads, and
    /// deduplicating paid content lets it be confirmed, or partially
    /// recovered, without payment.
    ProtectedCannotBePublic {
        manifest_id: ContentId,
        asset_id: AssetId,
    },
    /// A binding was attempted by an address that does not own the asset.
    NotTheAssetOwner {
        expected: Address,
        provided: Address,
    },
}

impl std::fmt::Display for ContentGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyBound {
                manifest_id,
                bound_to,
            } => write!(
                f,
                "content {manifest_id} is already sold as asset {}",
                hex::encode(bound_to.0)
            ),
            Self::ProtectedCannotBePublic {
                manifest_id,
                asset_id,
            } => write!(
                f,
                "content {manifest_id} is sold as asset {} and cannot be declared public; \
                 the public class is deduplicated, which would let the content be \
                 confirmed without payment",
                hex::encode(asset_id.0)
            ),
            Self::NotTheAssetOwner { expected, provided } => write!(
                f,
                "asset is owned by {expected} but the binding was signed by {provided}"
            ),
        }
    }
}

impl std::error::Error for ContentGateError {}

/// Which stored objects are sold through Polen.
///
/// Deliberately a plain map rather than a field on the storage object header. A
/// manifest is content-addressed: its id is the hash of its own contents, so
/// two uploaders sharding the same bytes get one id. Whether those bytes are
/// *for sale* is not a property of the bytes, it is a property of an
/// agreement, and folding it into the id would give the same content two
/// identities depending on whether someone had listed it.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ProtectedContent {
    /// `manifest_id -> asset_id`. Append-only by construction: there is no
    /// removal method, for the reason in the module doc.
    #[serde(with = "crate::core::map_keys")]
    bindings: BTreeMap<ContentId, AssetId>,
}

impl ProtectedContent {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind stored content to a Polen asset.
    ///
    /// `asset_owner` is the owner recorded on the `DataAsset`, and
    /// `caller` is whoever signed the binding; they have to match, or one
    /// account could put another account's content behind its own paywall.
    ///
    /// # Errors
    ///
    /// [`ContentGateError::NotTheAssetOwner`] when the caller does not own
    /// the asset, and [`ContentGateError::AlreadyBound`] when the content is
    /// already sold under a different asset. Rebinding to the *same* asset is
    /// accepted and does nothing, so a retried transaction is not an error.
    pub fn bind(
        &mut self,
        manifest_id: ContentId,
        asset_id: AssetId,
        asset_owner: Address,
        caller: Address,
    ) -> Result<(), ContentGateError> {
        if asset_owner != caller {
            return Err(ContentGateError::NotTheAssetOwner {
                expected: asset_owner,
                provided: caller,
            });
        }
        match self.asset_for(&manifest_id) {
            Some(existing) if existing == asset_id => Ok(()),
            Some(existing) => Err(ContentGateError::AlreadyBound {
                manifest_id,
                bound_to: existing,
            }),
            None => {
                self.bindings.insert(manifest_id, asset_id);
                Ok(())
            }
        }
    }

    /// Which asset sells this content, if any.
    ///
    /// Content is its digest. An id that repeats the digest of sold content
    /// under another length or kind names the same bytes, so it finds the
    /// same asset: matched field by field, a wrong length was enough to list
    /// or publish what another account sells.
    #[must_use]
    pub fn asset_for(&self, manifest_id: &ContentId) -> Option<AssetId> {
        use crate::bud::content_id::ContentIdKind;
        [ContentIdKind::Public, ContentIdKind::Sealed]
            .into_iter()
            .find_map(|kind| {
                let id = |len| ContentId {
                    kind,
                    digest: manifest_id.digest,
                    len,
                };
                self.bindings.range(id(0)..=id(u64::MAX)).next()
            })
            .map(|(_, asset)| *asset)
    }

    /// How many objects are behind a paywall. Used by the state root and by
    /// operators reporting what they hold.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Refuse to let protected content enter the public, deduplicated class.
    ///
    /// Called on the declaration path rather than the read path, because the
    /// damage from deduplicating paid content happens at registration: once
    /// the id is a hash of plaintext that anyone can recompute, the leak is
    /// already available and revoking the listing does not take it back.
    ///
    /// # Errors
    ///
    /// [`ContentGateError::ProtectedCannotBePublic`] when the content is
    /// bound to an asset.
    pub fn check_may_be_public(&self, manifest_id: &ContentId) -> Result<(), ContentGateError> {
        self.asset_for(manifest_id).map_or(Ok(()), |asset_id| {
            Err(ContentGateError::ProtectedCannotBePublic {
                manifest_id: *manifest_id,
                asset_id,
            })
        })
    }

    /// Domain-tagged digest for the state root.
    ///
    /// Ordered by construction: `BTreeMap` iterates by key, so every node
    /// hashes the same bytes. An unordered map here would give two honest
    /// nodes two different roots.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(8 + self.bindings.len() * 64);
        buf.extend_from_slice(&(self.bindings.len() as u64).to_le_bytes());
        for (manifest, asset) in &self.bindings {
            buf.extend_from_slice(&manifest.canonical_bytes());
            buf.extend_from_slice(&asset.0);
        }
        hash_fields_bytes(&[b"BDLM_POLLEN_PROTECTED_CONTENT_V2", &buf])
    }
}

#[cfg(test)]
impl ProtectedContent {
    /// Whether this content is sold through Polen.
    #[must_use]
    pub(crate) fn is_protected(&self, manifest_id: &ContentId) -> bool {
        self.bindings.contains_key(manifest_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mid(b: u8) -> ContentId {
        ContentId::from_public_digest([b; 32], 0)
    }
    fn aid(b: u8) -> AssetId {
        AssetId([b; 32])
    }
    fn addr(b: u8) -> Address {
        Address([b; 32])
    }

    #[test]
    fn protected_content_cannot_be_declared_public() {
        // The deduplication leak. The public class keys on content, so a
        // listed asset in that class could be confirmed, or partially
        // brute-forced, without buying it.
        let mut gate = ProtectedContent::new();
        gate.bind(mid(1), aid(9), addr(5), addr(5)).unwrap();

        let err = gate
            .check_may_be_public(&mid(1))
            .expect_err("sold content must stay out of the deduplicated class");
        assert!(
            matches!(err, ContentGateError::ProtectedCannotBePublic { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn unlisted_content_may_be_public() {
        // Third canary. If this failed, the rule above would be blocking
        // deduplication for the entire network rather than for paid content.
        let gate = ProtectedContent::new();
        assert!(gate.check_may_be_public(&mid(1)).is_ok());
    }

    #[test]
    fn content_cannot_be_rebound_to_a_second_asset() {
        // Otherwise a second seller lists bytes the first seller is already
        // selling, and a grant from either would open it.
        let mut gate = ProtectedContent::new();
        gate.bind(mid(1), aid(9), addr(5), addr(5)).unwrap();

        let err = gate
            .bind(mid(1), aid(8), addr(6), addr(6))
            .expect_err("already sold under another asset");
        match err {
            ContentGateError::AlreadyBound { bound_to, .. } => assert_eq!(bound_to, aid(9)),
            other => panic!("wrong error: {other:?}"),
        }
    }

    /// The digest is the content. Another length or kind next to it names
    /// the same bytes and neither sells them again nor frees them.
    #[test]
    fn a_wrong_length_does_not_make_other_content() {
        use crate::bud::content_id::ContentIdKind;
        let mut gate = ProtectedContent::new();
        gate.bind(mid(1), aid(9), addr(5), addr(5)).unwrap();
        for (kind, len) in [
            (ContentIdKind::Public, 1),
            (ContentIdKind::Public, u64::MAX),
            (ContentIdKind::Sealed, 0),
            (ContentIdKind::Sealed, 77),
        ] {
            let twin = ContentId {
                kind,
                digest: [1; 32],
                len,
            };
            assert_eq!(gate.asset_for(&twin), Some(aid(9)));
            assert!(gate.check_may_be_public(&twin).is_err());
            assert!(gate.bind(twin, aid(8), addr(6), addr(6)).is_err());
        }
        assert_eq!(gate.asset_for(&mid(2)), None);
        assert_eq!(gate.asset_for(&mid(0)), None);
    }

    /// The root covers the whole id, so two nodes that hold different
    /// lengths for one digest do not agree on a root.
    #[test]
    fn the_root_covers_the_whole_content_id() {
        let root = |len| {
            let mut gate = ProtectedContent::new();
            let id = ContentId::from_public_digest([1; 32], len);
            gate.bind(id, aid(9), addr(5), addr(5)).unwrap();
            gate.root()
        };
        assert_ne!(root(1), root(2));
    }

    #[test]
    fn rebinding_to_the_same_asset_is_not_an_error() {
        // A retried or replayed transaction must not fail, or an owner sees
        // an error for a state that is already what they asked for.
        let mut gate = ProtectedContent::new();
        gate.bind(mid(1), aid(9), addr(5), addr(5)).unwrap();
        gate.bind(mid(1), aid(9), addr(5), addr(5))
            .expect("idempotent");
        assert_eq!(gate.len(), 1);
    }

    #[test]
    fn only_the_asset_owner_may_put_content_behind_its_paywall() {
        // Without this, any account could list someone else's content and
        // collect for reads of it.
        let mut gate = ProtectedContent::new();
        let err = gate
            .bind(mid(1), aid(9), addr(5), addr(7))
            .expect_err("caller does not own the asset");
        assert!(
            matches!(err, ContentGateError::NotTheAssetOwner { .. }),
            "got {err:?}"
        );
        assert!(
            !gate.is_protected(&mid(1)),
            "a refused bind must write nothing"
        );
    }

    #[test]
    fn a_refused_bind_leaves_no_trace() {
        // `bind` takes `&mut self`, so a matching error type only proves half
        // the property. The other half is that nothing was written.
        let mut gate = ProtectedContent::new();
        gate.bind(mid(1), aid(9), addr(5), addr(5)).unwrap();
        let before = gate.root();

        let _ = gate.bind(mid(1), aid(8), addr(6), addr(6));
        assert_eq!(
            gate.root(),
            before,
            "a refused rebind must not change state"
        );
    }

    #[test]
    fn the_root_is_order_independent() {
        // Two nodes inserting the same bindings in different orders have to
        // reach the same root, or they accept different blocks.
        let mut a = ProtectedContent::new();
        let mut b = ProtectedContent::new();
        for i in [3u8, 1, 2] {
            a.bind(mid(i), aid(i), addr(1), addr(1)).unwrap();
        }
        for i in [1u8, 2, 3] {
            b.bind(mid(i), aid(i), addr(1), addr(1)).unwrap();
        }
        assert_eq!(a.root(), b.root());
    }

    #[test]
    fn the_root_changes_when_a_binding_is_added() {
        // The canary for the test above: a root that never changed would
        // also be order independent, and useless.
        let mut g = ProtectedContent::new();
        let empty = g.root();
        g.bind(mid(1), aid(9), addr(5), addr(5)).unwrap();
        assert_ne!(g.root(), empty);
    }

    // --- the declaration path, which is where this refusal has to run ---

    #[test]
    fn the_public_refusal_names_the_asset_that_caused_it() {
        // A registration that fails has to tell the uploader which asset is
        // in the way. "Refused" alone leaves an operator guessing whether the
        // binding is theirs, stale, or someone else's.
        let mut gate = ProtectedContent::default();
        gate.bind(mid(1), aid(7), addr(9), addr(9)).unwrap();

        match gate.check_may_be_public(&mid(1)) {
            Err(ContentGateError::ProtectedCannotBePublic {
                manifest_id,
                asset_id,
            }) => {
                assert_eq!(manifest_id, mid(1));
                assert_eq!(asset_id, aid(7));
            }
            other => panic!("expected a named refusal, got {other:?}"),
        }
    }

    #[test]
    fn unbound_content_may_still_register_as_plaintext() {
        // The refusal has to stay narrow. Most content is not for sale, and a
        // check that refused everything would push honest uploads into
        // needless encryption and take deduplication away from the class that
        // benefits from it most.
        let gate = ProtectedContent::default();
        assert!(gate.check_may_be_public(&mid(2)).is_ok());
    }

    #[test]
    fn the_refusal_survives_the_asset_being_delisted() {
        // Measured reasoning rather than a guess: the leak is the id itself.
        // Once a plaintext ContentId is on chain, anyone holding a candidate
        // file can confirm it, so withdrawing the listing afterwards does not
        // withdraw the confirmation. The binding therefore has to keep
        // refusing after the sale is over, which is the same property that
        // makes bindings permanent.
        let mut gate = ProtectedContent::default();
        gate.bind(mid(3), aid(4), addr(1), addr(1)).unwrap();
        assert!(gate.check_may_be_public(&mid(3)).is_err());

        // Re-binding to the same asset is idempotent, so a retried
        // registration is not an error. What matters is that it does not
        // clear the binding: the refusal still holds afterwards.
        assert!(gate.bind(mid(3), aid(4), addr(1), addr(1)).is_ok());
        assert!(gate.check_may_be_public(&mid(3)).is_err());

        // And it cannot be moved to a different asset, which would be the
        // way to launder a binding away.
        assert!(gate.bind(mid(3), aid(5), addr(1), addr(1)).is_err());
        assert!(gate.check_may_be_public(&mid(3)).is_err());
    }
}
