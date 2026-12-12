//! BNS resolution: the browser's real trust problem.
//!
//! # Content addressing does not solve this
//!
//! A node that answers `ayaz.bud` with an attacker's content identity shows a
//! page that is **verified and wrong**: the bytes are consistent with their
//! hash, but that hash does not belong to the name that was asked for. Byte
//! verification says nothing here, because what is wrong is not the bytes, it
//! is the mapping.
//!
//! The decision: BNS resolution is settled **with a state proof**, and an
//! answer without one does not count as verified.
//!
//! # What can actually be proven today, stated plainly
//!
//! `AccountState::calculate_state_root` (`src/core/account.rs:1966`) folds the
//! BNS registry into the state root like this:
//!
//! ```text
//! if !self.bns_registry.is_empty() {
//!     final_hasher.update(b"bns_v1");
//!     final_hasher.update(self.bns_registry.root());
//! }
//! ```
//!
//! and `BnsRegistry::root()` (`src/bns/registry.rs:299`) writes **the whole
//! registry into a single SHA-256 stream**. So there is **no structure** on
//! chain today that can produce a proof for one name: verifying the `bns_v1`
//! root requires holding the entire registry.
//!
//! That has three consequences, and all three are written down:
//!
//! 1. [`BnsInclusionProof::Registry`] - verification against the whole
//!    registry. Correct, but it does not scale; it works for a small registry
//!    and not for a hundred thousand names.
//! 2. [`BnsInclusionProof::PerName`] - a Merkle proof per name. The chain does
//!    **not produce this today**; `BnsRegistry::root()` would have to become a
//!    Merkle tree, and that is a **consensus surface change**, not a decision
//!    this browser gets to make on its own.
//! 3. With no proof the verdict is [`Strength::RpcClaimOnly`]. Quietly saying
//!    `Verified` would be selling a guarantee that does not exist.
//!
//! This is the most important sentence in the file: **BNS resolution is not
//! provable today, and the browser does not hide that.**

use crate::content_id::ContentId;
use crate::evidence::{Claim, Evidence, Strength};
use sha2::{Digest, Sha256};

/// A resolution answer from the chain.
///
/// The fields match `BnsResolved` (`src/bns/types.rs`); the ones this browser
/// does not need are not carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedName {
    pub name: String,
    /// The 32-byte owner address.
    pub owner: [u8; 32],
    pub storage_root: Option<[u8; 32]>,
    /// The digest of the content the name serves.
    pub content_id: Option<ContentId>,
    /// The 32 bytes the name leaf commits to for that content
    /// ([`content_binding`]). `content_id` is proven only through them.
    pub content_binding: Option<[u8; 32]>,
    pub is_expired: bool,
}

/// The content reference a name carries, as the registry binds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameContent {
    pub sealed: bool,
    pub digest: [u8; 32],
    pub len: u64,
    pub object_commitment: [u8; 32],
    pub nft_id: Option<[u8; 32]>,
}

/// The commitment the name leaf carries for its content
/// (`BDLM_BUD_BNS_BINDING_V1`), matching `BudNameBinding::digest` in
/// `budlum-core`. It covers the name and the owner, so a reference lifted
/// from one name does not verify under another.
#[must_use]
pub fn content_binding(name: &str, owner: [u8; 32], content: &NameContent) -> [u8; 32] {
    crate::content_id::hash_fields_bytes(&[
        b"BDLM_BUD_BNS_BINDING_V1",
        name.as_bytes(),
        &owner,
        &[u8::from(content.sealed)],
        &content.digest,
        &content.len.to_le_bytes(),
        &content.object_commitment,
        &[u8::from(content.nft_id.is_some())],
        &content.nft_id.unwrap_or([0u8; 32]),
    ])
}

/// Proof that a resolution belongs to the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BnsInclusionProof {
    /// The whole registry. What `BnsRegistry::root()` produces today is
    /// computed from this stream, so verifying means re-hashing the entire
    /// registry.
    Registry {
        /// `base_cost`, the first field that goes into the root.
        base_cost: u64,
        /// The `(name, owner, expires_at, content_id)` tuple, in `BTreeMap`
        /// order. The on-chain `root()` writes more fields than this; this
        /// version carries only the fields the browser reads, and **therefore
        /// cannot produce the full root**. The `verify` below reports that as
        /// a shortfall, not as a success.
        entries: Vec<RegistryEntry>,
    },
    /// A per-name path in the sparse name tree behind `BnsRegistry::root()`
    /// (`BDLM_BNS_LEAF_V1`, `BDLM_BNS_KEY_V1`, `BDLM_BNS_SMT_LEAF_V1`,
    /// `BDLM_BNS_SMT_NODE_V1`, `BDLM_BNS_REGISTRY_V3`). The side at each level
    /// is a bit of the name's key, so the path carries no directions.
    PerName {
        expires_at: u64,
        extras_digest: [u8; 32],
        meta_digest: [u8; 32],
        siblings: Vec<[u8; 32]>,
    },
    /// No proof: an RPC answered, and that is all.
    None,
}

/// One row of the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    pub name: String,
    pub owner: [u8; 32],
    pub expires_at: u64,
    pub content_id: Option<ContentId>,
    /// The storage root the registry holds for the name. The resolver's own
    /// `storage_root` is compared with it, because the page can be fetched
    /// through that root when `content_id` is absent.
    pub storage_root: Option<[u8; 32]>,
}

/// Evaluate a BNS resolution together with its proof.
///
/// `expected_bns_root` is the value `AccountState` writes into the state root
/// under the `bns_v1` tag, and `current_epoch` is the epoch of the header that
/// root was read from. A proven entry is expired when its `expires_at` is not
/// after that epoch, the same rule as `BnsRegistry::resolve`.
#[must_use]
pub fn evaluate(
    resolved: &ResolvedName,
    proof: &BnsInclusionProof,
    expected_bns_root: Option<[u8; 32]>,
    current_epoch: u64,
) -> Evidence {
    let mut evidence = Evidence::new();

    if resolved.is_expired {
        evidence.push(Claim::new(
            "bns-resolution",
            Strength::Refused,
            "the registration has expired, and an expired name binds to no content",
        ));
        return evidence;
    }
    if resolved.name.is_empty() || resolved.owner == [0u8; 32] {
        evidence.push(Claim::new(
            "bns-resolution",
            Strength::Refused,
            "the resolved record carries an empty name or zero owner address",
        ));
        return evidence;
    }

    match proof {
        BnsInclusionProof::None => {
            evidence.push(Claim::new(
                "bns-resolution",
                Strength::RpcClaimOnly,
                "no state proof arrived; this answer is one node's assertion and a node \
                 can lie. Even if the content hash checks out, the page shown may not \
                 belong to the name that was asked for",
            ));
        }
        BnsInclusionProof::PerName {
            expires_at,
            extras_digest,
            meta_digest,
            siblings,
        } => {
            evidence.push(evaluate_per_name_claim(
                resolved,
                (*expires_at, *extras_digest, *meta_digest),
                siblings,
                expected_bns_root,
                current_epoch,
            ));
        }
        BnsInclusionProof::Registry { base_cost, entries } => {
            let Some(expected) = expected_bns_root else {
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::RpcClaimOnly,
                    "a registry was presented, but no bns_v1 root was given to compare it against",
                ));
                return evidence;
            };
            // The on-chain registry iterates its names in ascending order, so
            // a faithful registry is strictly ascending: no duplicate names,
            // no reordering, and no entry without a name or an owner.
            let ascending = entries.windows(2).all(|pair| pair[0].name < pair[1].name);
            if !ascending {
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::Refused,
                    "the presented registry has duplicate or unsorted name entries and is ambiguous",
                ));
                return evidence;
            }
            if entries
                .iter()
                .any(|e| e.name.is_empty() || e.owner == [0u8; 32])
            {
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::Refused,
                    "the presented registry holds an entry with an empty name or a zero owner",
                ));
                return evidence;
            }
            let found = entries.iter().find(|e| {
                e.name == resolved.name
                    && e.owner == resolved.owner
                    && e.content_id == resolved.content_id
                    && e.storage_root == resolved.storage_root
            });
            let Some(entry) = found else {
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::Refused,
                    "the resolved record is not in the presented registry; the answer contradicts it",
                ));
                return evidence;
            };
            if entry.expires_at <= current_epoch {
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::Refused,
                    "the proven entry has expired at the current epoch, whatever the resolver \
                     reported, and an expired name binds to no content",
                ));
                return evidence;
            }
            let computed = partial_registry_root(*base_cost, entries);
            if computed == expected {
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::Verified,
                    "the registry reproduced the bns_v1 root, and the record is in it",
                ));
            } else {
                // This is the expected case: this version does not carry all
                // of `root()`'s fields. What is wrong is the proof format, not
                // the registry.
                evidence.push(Claim::new(
                    "bns-resolution",
                    Strength::RpcClaimOnly,
                    "the presented registry did not reproduce the bns_v1 root. On its own \
                     that is not a sign of lying: BnsRegistry::root() also writes the \
                     resolver, address, consensus_domain_id, storage_root, \
                     storage_domain_id, storage_root_height and subdomains fields, and \
                     this proof format does not carry them. The proof format is \
                     incomplete, so the answer is not verified",
                ));
            }
        }
    }

    evidence
}

fn evaluate_per_name_claim(
    resolved: &ResolvedName,
    digests: (u64, [u8; 32], [u8; 32]),
    siblings: &[[u8; 32]],
    expected_bns_root: Option<[u8; 32]>,
    current_epoch: u64,
) -> Claim {
    if resolved.content_id.is_some() && resolved.content_binding.is_none() {
        return Claim::new(
            "bns-resolution",
            Strength::Refused,
            "the resolved content_id has no committed content_binding in the per-name proof",
        );
    }
    let (expires_at, extras_digest, meta_digest) = digests;
    let leaf = bns_leaf_digest(
        &resolved.name,
        resolved.owner,
        expires_at,
        resolved.content_binding,
        resolved.storage_root,
        extras_digest,
    );
    let Some(names_root_candidate) = fold_bns_merkle_branch(&resolved.name, leaf, siblings) else {
        return Claim::new(
            "bns-resolution",
            Strength::Refused,
            "malformed per-name proof: the path is deeper than the name tree",
        );
    };
    let Some(expected) = expected_bns_root else {
        return Claim::new(
            "bns-resolution",
            Strength::RpcClaimOnly,
            "a per-name Merkle proof was presented, but no bns_v1 root was given to compare it against",
        );
    };
    if expires_at <= current_epoch {
        return Claim::new(
            "bns-resolution",
            Strength::Refused,
            "the proven entry has expired at the current epoch, whatever the resolver \
             reported, and an expired name binds to no content",
        );
    }
    let computed = bns_registry_root_from_parts(meta_digest, names_root_candidate);
    if computed == expected {
        Claim::new(
            "bns-resolution",
            Strength::Verified,
            "the per-name Merkle proof reproduced the bns_v1 root, and the record is live",
        )
    } else {
        Claim::new(
            "bns-resolution",
            Strength::Refused,
            "the per-name Merkle proof did not reproduce the bns_v1 root; the resolved record contradicts state",
        )
    }
}

fn bns_leaf_digest(
    name: &str,
    owner: [u8; 32],
    expires_at: u64,
    content_binding: Option<[u8; 32]>,
    storage_root: Option<[u8; 32]>,
    extras_digest: [u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_BNS_LEAF_V1");
    hasher.update((name.len() as u64).to_le_bytes());
    hasher.update(name.as_bytes());
    hasher.update(owner);
    hasher.update(expires_at.to_le_bytes());
    match content_binding {
        Some(binding) => {
            hasher.update([1u8]);
            hasher.update(binding);
        }
        None => hasher.update([0u8]),
    }
    match storage_root {
        Some(sr) => {
            hasher.update([1u8]);
            hasher.update(sr);
        }
        None => hasher.update([0u8]),
    }
    hasher.update(extras_digest);
    hasher.finalize().into()
}

/// Fold the path of `name` from its record digest up to the names root.
///
/// The key is `SHA-256("BDLM_BNS_KEY_V1" || name)`, the leaf node binds the
/// record digest to that key, and each level puts the running digest on the
/// side its key bit names (most significant bit first, set is right).
fn fold_bns_merkle_branch(name: &str, leaf: [u8; 32], siblings: &[[u8; 32]]) -> Option<[u8; 32]> {
    if siblings.len() > 256 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_BNS_KEY_V1");
    hasher.update(name.as_bytes());
    let key: [u8; 32] = hasher.finalize().into();
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_BNS_SMT_LEAF_V1");
    hasher.update(key);
    hasher.update(leaf);
    let mut acc: [u8; 32] = hasher.finalize().into();
    let mut depth = siblings.len();
    for sib in siblings {
        depth = depth.checked_sub(1)?;
        let right = key
            .get(depth / 8)
            .is_some_and(|byte| (byte >> (7 - (depth % 8))) & 1 == 1);
        let mut hasher = Sha256::new();
        hasher.update(b"BDLM_BNS_SMT_NODE_V1");
        if right {
            hasher.update(sib);
            hasher.update(acc);
        } else {
            hasher.update(acc);
            hasher.update(sib);
        }
        acc = hasher.finalize().into();
    }
    Some(acc)
}

fn bns_registry_root_from_parts(meta_digest: [u8; 32], names_merkle_root: [u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_BNS_REGISTRY_V3");
    hasher.update(meta_digest);
    hasher.update(names_merkle_root);
    hasher.finalize().into()
}

/// A **partial** reproduction of legacy stream roots (`BnsInclusionProof::Registry`).
///
/// Deliberately incomplete, and its name says so. The full root also covers
/// six fields the browser never reads, plus subdomain names; carrying those
/// here would mean a browser downloading an entire registry. This function's
/// job is to make it **measurable** why the proof format is not enough.
#[must_use]
pub fn partial_registry_root(base_cost: u64, entries: &[RegistryEntry]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_BNS_REGISTRY_V3");
    hasher.update(base_cost.to_le_bytes());
    hasher.update((entries.len() as u64).to_le_bytes());
    for e in entries {
        hasher.update((e.name.len() as u64).to_le_bytes());
        hasher.update(e.name.as_bytes());
        hasher.update(e.owner);
        hasher.update(e.expires_at.to_le_bytes());
        // The on-chain `root()` writes the resolver/address/domain/storage fields
        // here. They are not written here, which is why this root does not hold.
        match e.content_id {
            Some(cid) => {
                hasher.update([1u8]);
                hasher.update(cid.0);
            }
            None => hasher.update([0u8]),
        }
        match e.storage_root {
            Some(root) => {
                hasher.update([1u8]);
                hasher.update(root);
            }
            None => hasher.update([0u8]),
        }
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved() -> ResolvedName {
        ResolvedName {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            storage_root: Some([9u8; 32]),
            content_id: Some(ContentId([9u8; 32])),
            content_binding: Some([0x5C; 32]),
            is_expired: false,
        }
    }

    #[test]
    fn an_expired_name_is_refused_before_any_proof_is_read() {
        let mut r = resolved();
        r.is_expired = true;
        let e = evaluate(&r, &BnsInclusionProof::None, None, 0);
        assert_eq!(e.weakest(), Strength::Refused);
        assert!(e.badge().contains("has expired"));
    }

    #[test]
    fn no_proof_is_a_claim_not_a_verification() {
        let e = evaluate(&resolved(), &BnsInclusionProof::None, None, 0);
        assert_eq!(e.weakest(), Strength::RpcClaimOnly);
        assert!(e.badge().contains("a node can lie"));
    }

    #[test]
    fn a_valid_per_name_merkle_proof_is_verified_and_forgery_or_expiry_is_refused() {
        let r = resolved();
        let extras = [0x42u8; 32];
        let meta = [0x24u8; 32];
        let sibling = [0x77u8; 32];
        let leaf = bns_leaf_digest(
            &r.name,
            r.owner,
            25,
            r.content_binding,
            r.storage_root,
            extras,
        );
        let names_root = fold_bns_merkle_branch(&r.name, leaf, &[sibling]).unwrap();
        let expected_root = bns_registry_root_from_parts(meta, names_root);

        let proof = BnsInclusionProof::PerName {
            expires_at: 25,
            extras_digest: extras,
            meta_digest: meta,
            siblings: vec![sibling],
        };

        // Without expected_bns_root -> RpcClaimOnly.
        let unanchored = evaluate(&r, &proof, None, 10);
        assert_eq!(unanchored.weakest(), Strength::RpcClaimOnly);

        // Live & matching expected_bns_root -> Verified!
        let ok = evaluate(&r, &proof, Some(expected_root), 10);
        assert_eq!(ok.weakest(), Strength::Verified);

        // Expired at header epoch 25 (even though r.is_expired == false) -> Refused!
        let lapsed = evaluate(&r, &proof, Some(expected_root), 25);
        assert_eq!(lapsed.weakest(), Strength::Refused);
        assert!(lapsed.badge().contains("has expired"));

        // Forged owner in resolver response -> Refused!
        let mut forged = r;
        forged.owner = [0xEE; 32];
        let bad = evaluate(&forged, &proof, Some(expected_root), 10);
        assert_eq!(bad.weakest(), Strength::Refused);
    }

    /// The numbers the node pins in `bns_proof_vectors_are_the_ones_light_clients_pin`.
    #[test]
    fn the_tree_fold_matches_the_node_vector() {
        let folded =
            fold_bns_merkle_branch("ayaz.bud", [0x55; 32], &[[0x44; 32], [0x66; 32]]).unwrap();
        assert_eq!(
            hex::encode(folded),
            "d706cddd816bc581463bdb4d6fc3b1fd3e43e9847636f3b7bc88cad8e95d6ed9"
        );
        assert!(fold_bns_merkle_branch("ayaz.bud", [0x55; 32], &vec![[0; 32]; 257]).is_none());
    }

    #[test]
    fn a_registry_missing_the_record_is_refused_not_downgraded() {
        let proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries: vec![RegistryEntry {
                name: String::from("other.bud"),
                owner: [2u8; 32],
                expires_at: 10,
                content_id: None,
                storage_root: None,
            }],
        };
        let e = evaluate(&resolved(), &proof, Some([0u8; 32]), 0);
        assert_eq!(e.weakest(), Strength::Refused);
        assert!(e.badge().contains("contradicts it"));
    }

    #[test]
    fn a_registry_that_reproduces_the_root_is_verified() {
        let entries = vec![RegistryEntry {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            expires_at: 10,
            content_id: Some(ContentId([9u8; 32])),
            storage_root: Some([9u8; 32]),
        }];
        let root = partial_registry_root(100, &entries);
        let proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries,
        };
        let e = evaluate(&resolved(), &proof, Some(root), 0);
        assert_eq!(e.weakest(), Strength::Verified);
    }

    #[test]
    fn a_registry_that_does_not_reproduce_the_root_explains_which_fields_are_missing() {
        let entries = vec![RegistryEntry {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            expires_at: 10,
            content_id: Some(ContentId([9u8; 32])),
            storage_root: Some([9u8; 32]),
        }];
        let proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries,
        };
        let e = evaluate(&resolved(), &proof, Some([0xFFu8; 32]), 0);
        assert_eq!(e.weakest(), Strength::RpcClaimOnly);
        assert!(e.badge().contains("storage_root_height"), "{}", e.badge());
    }

    #[test]
    fn the_partial_root_is_deterministic() {
        let entries = vec![RegistryEntry {
            name: String::from("a.bud"),
            owner: [3u8; 32],
            expires_at: 1,
            content_id: None,
            storage_root: None,
        }];
        assert_eq!(
            partial_registry_root(100, &entries),
            partial_registry_root(100, &entries)
        );
        assert_ne!(
            partial_registry_root(100, &entries),
            partial_registry_root(101, &entries)
        );
    }

    #[test]
    fn a_storage_root_the_registry_does_not_hold_is_refused() {
        // The resolver names no content_id and hands out a storage_root of its
        // own choosing; the proven entry holds a different one.
        let mut r = resolved();
        r.content_id = None;
        r.storage_root = Some([0xAAu8; 32]);
        let entries = vec![RegistryEntry {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            expires_at: 10,
            content_id: None,
            storage_root: Some([0xBBu8; 32]),
        }];
        let root = partial_registry_root(100, &entries);
        let proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries,
        };
        let e = evaluate(&r, &proof, Some(root), 0);
        assert_eq!(e.weakest(), Strength::Refused);
    }

    #[test]
    fn a_lapsed_proven_entry_is_refused_even_if_the_resolver_says_live() {
        let entries = vec![RegistryEntry {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            expires_at: 10,
            content_id: Some(ContentId([9u8; 32])),
            storage_root: Some([9u8; 32]),
        }];
        let root = partial_registry_root(100, &entries);
        let proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries,
        };
        // resolved() reports is_expired = false.
        let e = evaluate(&resolved(), &proof, Some(root), 10);
        assert_eq!(e.weakest(), Strength::Refused);
        assert!(e.badge().contains("has expired"), "{}", e.badge());
        let live = evaluate(&resolved(), &proof, Some(root), 9);
        assert_eq!(live.weakest(), Strength::Verified);
    }

    // The same bytes `BudNameBinding::digest` yields in `budlum-core` for
    // this name, owner and reference; the vector is pinned on both sides.
    #[test]
    fn the_content_binding_matches_the_registry_vector() {
        let content = NameContent {
            sealed: false,
            digest: [2u8; 32],
            len: 1024,
            object_commitment: [3u8; 32],
            nft_id: None,
        };
        assert_eq!(
            hex::encode(content_binding("ayaz.bud", [1u8; 32], &content)),
            "1574ec76c212ba8746e519b14bcdf1e4e6c9e3d46162cbeb4f1688d9cd2be8bb"
        );
        assert_ne!(
            content_binding("ayaz.bud", [1u8; 32], &content),
            content_binding("other.bud", [1u8; 32], &content)
        );
        assert_ne!(
            content_binding("ayaz.bud", [1u8; 32], &content),
            content_binding("ayaz.bud", [4u8; 32], &content)
        );
    }

    #[test]
    fn per_name_proof_refuses_unbound_content_id_and_duplicate_registry_names() {
        // An on-chain name has no content_binding, so the leaf commits to None.
        // A malicious RPC attaches an arbitrary content_id to the valid proof;
        // the browser must refuse rather than minting a Verified badge.
        let unbound_with_forged_cid = ResolvedName {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            storage_root: None,
            content_id: Some(ContentId([0xAA; 32])),
            content_binding: None,
            is_expired: false,
        };
        let extras = [0x42u8; 32];
        let meta = [0x24u8; 32];
        let sibling = [0x77u8; 32];
        let leaf = bns_leaf_digest(
            &unbound_with_forged_cid.name,
            unbound_with_forged_cid.owner,
            25,
            None,
            None,
            extras,
        );
        let names_root =
            fold_bns_merkle_branch(&unbound_with_forged_cid.name, leaf, &[sibling]).unwrap();
        let expected_root = bns_registry_root_from_parts(meta, names_root);
        let proof = BnsInclusionProof::PerName {
            expires_at: 25,
            extras_digest: extras,
            meta_digest: meta,
            siblings: vec![sibling],
        };
        let forged = evaluate(&unbound_with_forged_cid, &proof, Some(expected_root), 10);
        assert_eq!(forged.weakest(), Strength::Refused);
        assert!(
            forged.badge().contains("content_binding"),
            "{}",
            forged.badge()
        );

        // A legitimately unbound name (both content_id and content_binding None) still verifies.
        let mut legitimately_unbound = unbound_with_forged_cid;
        legitimately_unbound.content_id = None;
        let ok = evaluate(&legitimately_unbound, &proof, Some(expected_root), 10);
        assert_eq!(ok.weakest(), Strength::Verified);

        // A Registry proof containing duplicate name entries is refused as ambiguous.
        let dup_entries = vec![
            RegistryEntry {
                name: String::from("ayaz.bud"),
                owner: [1u8; 32],
                expires_at: 25,
                content_id: Some(ContentId([9u8; 32])),
                storage_root: Some([9u8; 32]),
            },
            RegistryEntry {
                name: String::from("ayaz.bud"),
                owner: [2u8; 32],
                expires_at: 25,
                content_id: Some(ContentId([0xEE; 32])),
                storage_root: None,
            },
        ];
        let dup_root = partial_registry_root(100, &dup_entries);
        let dup_proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries: dup_entries,
        };
        let dup = evaluate(&resolved(), &dup_proof, Some(dup_root), 10);
        assert_eq!(dup.weakest(), Strength::Refused);
        assert!(dup.badge().contains("duplicate"), "{}", dup.badge());
    }

    #[test]
    fn evaluate_refuses_zero_owner_and_unsorted_or_duplicate_registry_entries() {
        let mut zero_owner = resolved();
        zero_owner.owner = [0u8; 32];
        let ev_zero = evaluate(&zero_owner, &BnsInclusionProof::None, None, 5);
        assert_eq!(
            ev_zero.weakest(),
            Strength::Refused,
            "zero-owner BNS record must be refused"
        );

        let entry_a = RegistryEntry {
            name: String::from("ayaz.bud"),
            owner: [1u8; 32],
            expires_at: 20,
            content_id: resolved().content_id,
            storage_root: None,
        };
        let dup_entries = vec![entry_a.clone(), entry_a];
        let dup_root = partial_registry_root(100, &dup_entries);
        let dup_proof = BnsInclusionProof::Registry {
            base_cost: 100,
            entries: dup_entries,
        };
        let ev_dup = evaluate(&resolved(), &dup_proof, Some(dup_root), 5);
        assert_eq!(
            ev_dup.weakest(),
            Strength::Refused,
            "duplicate/unsorted RegistryEntry list must be refused"
        );
    }
}
