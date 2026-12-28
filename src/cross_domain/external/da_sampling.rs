//! Modular Data-Availability Sampling (`DAS`) + Namespace Merkle Tree (`NMT`)
//! external finality adapter (`da-sampling-v1`).
//!
//! Verifies data-availability commitments from modular DA networks (Celestia,
//! Avail, `EigenDA`, and sovereign rollup DA layers) against a governance-pinned
//! namespace and slashable DA attestation committee:
//!
//! 1. **2D Erasure-Coded Data Root Binding**: binds `data_root` to a power-of-two
//!    `square_size` plus both axis commitments (`row_roots_root`, `col_roots_root`).
//! 2. **Namespace Merkle Tree (`NMT`) Monotonicity & Inclusion**: verifies a
//!    namespace-flagged binary Merkle proof showing the rollup's `blob_commitment`
//!    under the pinned `namespace_id`, rejecting any non-monotonic internal range
//!    (`left.max_ns > right.min_ns`) that would hide or splice namespace shares.
//! 3. **Distinct 2D `(row, col)` Share Sampling**: requires at least `min_samples`
//!    unique coordinates, each simultaneously Merkle-proven into its row root
//!    (proven into `row_roots_root`) AND its column root (proven into
//!    `col_roots_root`) so withheld shares cannot pass without breaking both axes.
//! 4. **Stake-Weighted `> 2/3` Committee Attestation**: verifies Ed25519 (plus
//!    optional paired disabled signature profile PQ) signatures over the DA header.
//!
//! What a committee can be convicted of is checked by [`adjudicate_da_fault`],
//! which `ExternalDomainTx::SubmitFaultProof` runs: two headers signed at one
//! height, and a certified square whose rows and columns name two different
//! shares in one cell. How the shares were erasure coded is not provable here:
//! the square's leaves are digests the DA network defines, and the namespace
//! leaf of the blob is one of them.

use crate::cross_domain::external::selftest::{
    BytePatch, ExpectedRefusal, FaultProbe, RefusalKind,
};
use crate::cross_domain::external::spec::{
    AdapterDescriptor, AdapterError, AdapterId, DomainKey, ExternalFinalityAdapter,
    FinalityAttestation, FinalityKind, RawConsensusEvidence, SecurityBacking, TimeUnit, TrustModel,
    VerificationPolicy,
};
use crate::crypto::facts::{AssumptionClass, CryptoObserver, ObservedScheme};
use crate::crypto::scheme::SchemeId;
use crate::domain::types::Hash32;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The adapter name of this family.
pub const ADAPTER_NAME: &str = "da-sampling-v1";
const ADAPTER_VERSION: u32 = 1;
const EVIDENCE_VERSION: u32 = 1;
const PAYLOAD_MAGIC: &[u8; 8] = b"BDLMDA01";
const MAX_DA_PAYLOAD_BYTES: usize = 512 * 1_024;
const MAX_DA_COMMITTEE: usize = 512;
const MAX_DA_SQUARE_SIZE: u16 = 1_024;
const MAX_DA_SAMPLES: usize = 128;
const MAX_DA_MERKLE_DEPTH: usize = 16;

/// One member of a slashable DA bridge attestation committee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaCommitteeMember {
    pub ed25519_pubkey: [u8; 32],
    pub voting_weight: u64,
    #[serde(default)]
    pub pq_pubkey: Vec<u8>,
}

/// Governance-pinned DA committee and rollup namespace configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedDaCommittee {
    /// Fixed 29/32-byte padded rollup namespace identifier.
    pub namespace_id: Hash32,
    /// Minimum distinct 2D `(row, col)` share samples required per attestation.
    pub min_samples: u16,
    /// Minimum permitted 2D extended data square dimension (power of two, `>= 2`).
    pub min_square_size: u16,
    /// Slashable validator set signing DA header commitments.
    pub members: Vec<DaCommitteeMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NmtSibling {
    min_ns: Hash32,
    max_ns: Hash32,
    digest: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DaNamespaceProof {
    row_index: u16,
    leaf_index: u16,
    blob_commitment: Hash32,
    nmt_siblings: Vec<NmtSibling>,
    row_root: Hash32,
    nmt_row_axis_branch: Vec<Hash32>,
    share_row_root: Hash32,
    share_to_row_branch: Vec<Hash32>,
    row_axis_branch: Vec<Hash32>,
    share_col_root: Hash32,
    share_to_col_branch: Vec<Hash32>,
    col_axis_branch: Vec<Hash32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DaShareSample {
    row: u16,
    col: u16,
    share_digest: Hash32,
    row_root: Hash32,
    share_to_row_branch: Vec<Hash32>,
    row_to_axis_branch: Vec<Hash32>,
    col_root: Hash32,
    share_to_col_branch: Vec<Hash32>,
    col_to_axis_branch: Vec<Hash32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// The header of an erasure-coded data-availability square.
///
/// Verified by [`DataAvailabilityAdapter`] and [`adjudicate_da_fault`].
pub struct DaHeader {
    pub height: u64,
    pub time_secs: u64,
    pub square_size: u16,
    pub nmt_roots_root: Hash32,
    pub row_roots_root: Hash32,
    pub col_roots_root: Hash32,
    pub data_root: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Committee attestation signature (Ed25519 plus optional disabled signature profile co-signature)
/// over a committed [`DaHeader`].
///
/// Verified by [`DataAvailabilityAdapter`] and [`adjudicate_da_fault`].
pub struct DaAttestationSig {
    pub signer_pubkey: [u8; 32],
    pub ed25519_sig: Vec<u8>,
    #[serde(default)]
    pub pq_sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DaAvailabilityEvidence {
    header: DaHeader,
    namespace_proof: DaNamespaceProof,
    samples: Vec<DaShareSample>,
    signatures: Vec<DaAttestationSig>,
}

#[must_use]
fn compute_da_data_root(
    square_size: u16,
    nmt_roots_root: &Hash32,
    row_roots_root: &Hash32,
    col_roots_root: &Hash32,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_DA_DATA_ROOT_V1",
        &square_size.to_le_bytes(),
        nmt_roots_root,
        row_roots_root,
        col_roots_root,
    ])
}

/// Deterministically derive `sample_count` distinct `(row, col)` coordinates
/// from the committed DA header and namespace statement via Fiat-Shamir so a
/// withholding producer cannot cherry-pick only unwithheld shares.
fn derive_das_sample_coordinates(
    network: &str,
    data_root: &Hash32,
    namespace_id: &Hash32,
    blob_commitment: &Hash32,
    square_size: u16,
    sample_count: u16,
) -> Result<BTreeSet<(u16, u16)>, AdapterError> {
    let total_cells = usize::from(square_size).saturating_mul(usize::from(square_size));
    let needed = usize::from(sample_count);
    if square_size == 0 || needed == 0 || needed > total_cells {
        return Err(AdapterError::ConsensusRule {
            rule: format!(
                "DA min_samples {sample_count} exceeds square cell capacity {total_cells}"
            ),
        });
    }
    let mask = square_size - 1;
    let mut coords = BTreeSet::new();
    let mut nonce = 0u64;
    while coords.len() < needed {
        let digest = crate::core::hash::hash_fields_bytes(&[
            b"BDLM_DA_SAMPLE_COORD_V1",
            network.as_bytes(),
            data_root,
            namespace_id,
            blob_commitment,
            &nonce.to_le_bytes(),
        ]);
        let r_bytes: [u8; 2] = digest
            .get(0..2)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 2]);
        let c_bytes: [u8; 2] = digest
            .get(2..4)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 2]);
        let r = u16::from_le_bytes(r_bytes) & mask;
        let c = u16::from_le_bytes(c_bytes) & mask;
        if coords.insert((r, c)) {
            nonce = nonce.saturating_add(1);
            continue;
        }
        nonce = nonce.saturating_add(1);
        if nonce > 65_536 {
            // Deterministic linear scan fallback guaranteeing termination when
            // `needed` approaches `total_cells`.
            for row in 0..square_size {
                for col in 0..square_size {
                    coords.insert((row, col));
                    if coords.len() == needed {
                        return Ok(coords);
                    }
                }
            }
        }
    }
    Ok(coords)
}

#[must_use]
fn hash_nmt_leaf(namespace_id: &Hash32, blob_commitment: &Hash32) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_DA_NMT_LEAF_V1", namespace_id, blob_commitment])
}

#[must_use]
fn hash_nmt_node(
    left: (&Hash32, &Hash32, &Hash32),
    right: (&Hash32, &Hash32, &Hash32),
) -> Option<(Hash32, Hash32, Hash32)> {
    let (l_min, l_max, l_hash) = left;
    let (r_min, r_max, r_hash) = right;
    if l_min > l_max || r_min > r_max || l_max > r_min {
        return None;
    }
    let digest = crate::core::hash::hash_fields_bytes(&[
        b"BDLM_DA_NMT_NODE_V1",
        l_min,
        l_max,
        l_hash,
        r_min,
        r_max,
        r_hash,
    ]);
    Some((*l_min, *r_max, digest))
}

#[must_use]
fn hash_da_axis_node(left: &Hash32, right: &Hash32) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_DA_AXIS_NODE_V1", left, right])
}

fn verify_axis_branch(
    leaf: &Hash32,
    index: u16,
    expected_depth: usize,
    branch: &[Hash32],
    expected_root: &Hash32,
) -> bool {
    if branch.len() != expected_depth || expected_depth > MAX_DA_MERKLE_DEPTH {
        return false;
    }
    if expected_depth < 16 && (index >> expected_depth) != 0 {
        return false;
    }
    let mut cur = *leaf;
    let mut idx = index;
    for sib in branch {
        cur = if idx & 1 == 0 {
            hash_da_axis_node(&cur, sib)
        } else {
            hash_da_axis_node(sib, &cur)
        };
        idx >>= 1;
    }
    bool::from(subtle::ConstantTimeEq::ct_eq(
        cur.as_slice(),
        expected_root.as_slice(),
    ))
}

#[must_use]
fn da_header_sign_bytes(network: &str, header: &DaHeader, namespace_id: &Hash32) -> Vec<u8> {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_DA_HEADER_VOTE_V1",
        network.as_bytes(),
        namespace_id,
        &header.height.to_le_bytes(),
        &header.time_secs.to_le_bytes(),
        &header.square_size.to_le_bytes(),
        &header.nmt_roots_root,
        &header.row_roots_root,
        &header.col_roots_root,
        &header.data_root,
    ])
    .to_vec()
}

#[cfg(test)]
fn encode_da_evidence(bundle: &DaAvailabilityEvidence) -> Result<Vec<u8>, String> {
    let body = bincode::serialize(bundle).map_err(|e| format!("DA encode failed: {e}"))?;
    let total = PAYLOAD_MAGIC.len().saturating_add(body.len());
    if total > MAX_DA_PAYLOAD_BYTES {
        return Err(format!(
            "DA payload size {total} exceeds ceiling {MAX_DA_PAYLOAD_BYTES}"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_da_evidence(payload: &[u8]) -> Result<DaAvailabilityEvidence, AdapterError> {
    if payload.len() < PAYLOAD_MAGIC.len() {
        return Err(AdapterError::Malformed {
            offset: 0,
            reason: "DA payload shorter than 8-byte magic prefix".into(),
        });
    }
    if payload.len() > MAX_DA_PAYLOAD_BYTES {
        return Err(AdapterError::Malformed {
            offset: MAX_DA_PAYLOAD_BYTES,
            reason: format!("DA payload exceeds {MAX_DA_PAYLOAD_BYTES} bytes"),
        });
    }
    if payload.get(0..8) != Some(PAYLOAD_MAGIC.as_slice()) {
        return Err(AdapterError::Malformed {
            offset: 0,
            reason: "DA payload magic mismatch".into(),
        });
    }
    let body = payload.get(8..).ok_or_else(|| AdapterError::Malformed {
        offset: 8,
        reason: "missing DA payload body".into(),
    })?;
    let decoded: DaAvailabilityEvidence =
        crate::network::bounded_bincode::decode_bounded_bincode(body, MAX_DA_PAYLOAD_BYTES)
            .map_err(|e| AdapterError::Malformed {
                offset: 8,
                reason: format!("invalid DA availability evidence: {e}"),
            })?;
    if bincode::serialized_size(&decoded).ok() != u64::try_from(body.len()).ok() {
        return Err(AdapterError::Malformed {
            offset: 8,
            reason: "trailing bytes after canonical DA availability evidence".to_string(),
        });
    }
    Ok(decoded)
}

/// External finality adapter verifying 2D DAS share openings, NMT inclusion,
/// and stake-weighted DA bridge committee quorum.
pub struct DataAvailabilityAdapter {
    network: String,
    pinned: Option<PinnedDaCommittee>,
    golden: Option<RawConsensusEvidence>,
    descriptor: AdapterDescriptor,
}

fn min_signers_for_quorum<I: IntoIterator<Item = u64>>(weights: I, total_stake: u128) -> u64 {
    let mut sorted: Vec<u64> = weights.into_iter().filter(|&w| w > 0).collect();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let mut acc = 0u128;
    let mut count = 0u64;
    for w in sorted {
        acc = acc.saturating_add(u128::from(w));
        count = count.saturating_add(1);
        if crate::consensus::quorum_math::has_strict_two_thirds(acc, total_stake) {
            return count;
        }
    }
    count.max(1)
}

impl DataAvailabilityAdapter {
    /// Construct a `DataAvailabilityAdapter` bound to `network` and its pinned committee.
    #[must_use]
    pub fn new(network: impl Into<String>, pinned: Option<PinnedDaCommittee>) -> Self {
        let set_size = pinned.as_ref().map_or(0, |p| p.members.len() as u64);
        Self {
            network: network.into(),
            pinned,
            golden: None,
            descriptor: AdapterDescriptor {
                id: AdapterId::from_name(ADAPTER_NAME),
                name: ADAPTER_NAME.to_string(),
                adapter_version: ADAPTER_VERSION,
                accepted_evidence_versions: vec![EVIDENCE_VERSION],
                consensus_kind: "modular-das-nmt-2d".to_string(),
                finality_kind: FinalityKind::EconomicFinality,
                required_depth: 1,
                time_unit: TimeUnit::Height,
                trust_model: TrustModel::HonestMajority { set_size },
            },
        }
    }

    /// Attach a golden sample for self-test admission replay.
    #[must_use]
    pub fn with_golden(mut self, golden: RawConsensusEvidence) -> Self {
        self.golden = Some(golden);
        self
    }

    fn verify_inner(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<(FinalityAttestation, bool), AdapterError> {
        if evidence.adapter != self.descriptor.id {
            return Err(AdapterError::WrongAdapter {
                expected: self.descriptor.name.clone(),
                found: hex::encode(evidence.adapter.as_bytes()),
            });
        }
        if evidence.evidence_version != EVIDENCE_VERSION {
            return Err(AdapterError::UnsupportedEvidenceVersion {
                version: evidence.evidence_version,
                accepted: EVIDENCE_VERSION.to_string(),
            });
        }
        if evidence.network != self.network {
            return Err(AdapterError::ConsensusRule {
                rule: format!(
                    "DA evidence network '{}' does not match pinned network '{}'",
                    evidence.network, self.network
                ),
            });
        }
        let Some(pinned) = &self.pinned else {
            return Err(AdapterError::ConsensusRule {
                rule: "no pinned DA committee/namespace; DA admission is closed".into(),
            });
        };
        if pinned.namespace_id == [0u8; 32]
            || pinned.min_samples == 0
            || usize::from(pinned.min_samples) > MAX_DA_SAMPLES
            || pinned.min_square_size < 2
            || !pinned.min_square_size.is_power_of_two()
        {
            return Err(AdapterError::ConsensusRule {
                rule: "pinned DA policy carries invalid namespace, min_samples, or min_square_size"
                    .into(),
            });
        }
        let bundle = decode_da_evidence(&evidence.payload)?;
        let header = &bundle.header;
        let ns_proof = &bundle.namespace_proof;

        if policy.require_declared_match {
            if evidence.declared_height != header.height {
                return Err(AdapterError::DeclarationMismatch { field: "height" });
            }
            if evidence.declared_root != ns_proof.blob_commitment {
                return Err(AdapterError::DeclarationMismatch { field: "root" });
            }
        }
        if policy.min_depth > 1 {
            return Err(AdapterError::InsufficientDepth {
                observed: 1,
                required: policy.min_depth,
            });
        }
        if policy.max_age > 0 {
            if header.height > policy.now {
                return Err(AdapterError::Stale {
                    age: header.height - policy.now,
                    max_age: policy.max_age,
                });
            }
            let age = policy.now - header.height;
            if age > policy.max_age {
                return Err(AdapterError::Stale {
                    age,
                    max_age: policy.max_age,
                });
            }
        }

        // 1. The square's geometry and its derived data root.
        check_header(header, pinned.min_square_size)?;
        let axis_depth = header.square_size.trailing_zeros() as usize;

        // 2. Verify Namespace Merkle Tree (NMT) monotonic range proof for blob_commitment
        //    and bind the exact NMT leaf digest into the 2D share matrix at (row_index, leaf_index).
        if ns_proof.blob_commitment == [0u8; 32]
            || ns_proof.row_index >= header.square_size
            || ns_proof.leaf_index >= header.square_size
            || ns_proof.nmt_siblings.len() != axis_depth
        {
            return Err(AdapterError::ConsensusRule {
                rule: "DA namespace proof indices, depth, or zero blob_commitment invalid".into(),
            });
        }
        let nmt_leaf = hash_nmt_leaf(&pinned.namespace_id, &ns_proof.blob_commitment);
        let mut cur_min = pinned.namespace_id;
        let mut cur_max = pinned.namespace_id;
        let mut cur_hash = nmt_leaf;
        let mut leaf_idx = ns_proof.leaf_index;
        for sib in &ns_proof.nmt_siblings {
            let combined = if leaf_idx & 1 == 0 {
                hash_nmt_node(
                    (&cur_min, &cur_max, &cur_hash),
                    (&sib.min_ns, &sib.max_ns, &sib.digest),
                )
            } else {
                hash_nmt_node(
                    (&sib.min_ns, &sib.max_ns, &sib.digest),
                    (&cur_min, &cur_max, &cur_hash),
                )
            };
            let Some((next_min, next_max, next_hash)) = combined else {
                return Err(AdapterError::ConsensusRule {
                    rule: "NMT namespace interval monotonicity violated".into(),
                });
            };
            cur_min = next_min;
            cur_max = next_max;
            cur_hash = next_hash;
            leaf_idx >>= 1;
        }
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            cur_hash.as_slice(),
            ns_proof.row_root.as_slice(),
        )) || cur_min > pinned.namespace_id
            || cur_max < pinned.namespace_id
        {
            return Err(AdapterError::ConsensusRule {
                rule: "NMT namespace inclusion proof does not reduce to declared row_root".into(),
            });
        }
        if !verify_axis_branch(
            &ns_proof.row_root,
            ns_proof.row_index,
            axis_depth,
            &ns_proof.nmt_row_axis_branch,
            &header.nmt_roots_root,
        ) {
            return Err(AdapterError::ConsensusRule {
                rule: "NMT row_root failed inclusion proof against header nmt_roots_root".into(),
            });
        }
        let leaf_bound_to_square = verify_axis_branch(
            &nmt_leaf,
            ns_proof.leaf_index,
            axis_depth,
            &ns_proof.share_to_row_branch,
            &ns_proof.share_row_root,
        ) && verify_axis_branch(
            &ns_proof.share_row_root,
            ns_proof.row_index,
            axis_depth,
            &ns_proof.row_axis_branch,
            &header.row_roots_root,
        ) && verify_axis_branch(
            &nmt_leaf,
            ns_proof.row_index,
            axis_depth,
            &ns_proof.share_to_col_branch,
            &ns_proof.share_col_root,
        ) && verify_axis_branch(
            &ns_proof.share_col_root,
            ns_proof.leaf_index,
            axis_depth,
            &ns_proof.col_axis_branch,
            &header.col_roots_root,
        );
        if !leaf_bound_to_square {
            return Err(AdapterError::ConsensusRule {
                rule: "NMT leaf failed dual-axis inclusion against header row/col roots".into(),
            });
        }

        // 3. Verify distinct 2D (row, col) availability samples
        //    covering every Fiat-Shamir challenge coordinate derived from data_root.
        let required_coords = derive_das_sample_coordinates(
            &self.network,
            &header.data_root,
            &pinned.namespace_id,
            &ns_proof.blob_commitment,
            header.square_size,
            pinned.min_samples,
        )?;
        if bundle.samples.len() < required_coords.len() || bundle.samples.len() > MAX_DA_SAMPLES {
            return Err(AdapterError::ConsensusRule {
                rule: format!(
                    "DA sample count {} outside {}..={MAX_DA_SAMPLES}",
                    bundle.samples.len(),
                    pinned.min_samples
                ),
            });
        }
        let mut seen_coords = BTreeSet::new();
        for sample in &bundle.samples {
            if sample.row >= header.square_size
                || sample.col >= header.square_size
                || sample.share_digest == [0u8; 32]
            {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA share sample coordinate out of square bounds or zero digest".into(),
                });
            }
            if !seen_coords.insert((sample.row, sample.col)) {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA sampling proof repeats (row, col) coordinate".into(),
                });
            }
            let row_ok = verify_axis_branch(
                &sample.share_digest,
                sample.col,
                axis_depth,
                &sample.share_to_row_branch,
                &sample.row_root,
            ) && verify_axis_branch(
                &sample.row_root,
                sample.row,
                axis_depth,
                &sample.row_to_axis_branch,
                &header.row_roots_root,
            );
            let col_ok = verify_axis_branch(
                &sample.share_digest,
                sample.row,
                axis_depth,
                &sample.share_to_col_branch,
                &sample.col_root,
            ) && verify_axis_branch(
                &sample.col_root,
                sample.col,
                axis_depth,
                &sample.col_to_axis_branch,
                &header.col_roots_root,
            );
            if !row_ok || !col_ok {
                return Err(AdapterError::ConsensusRule {
                    rule: format!(
                        "DA sample at ({}, {}) failed dual-axis row/column inclusion",
                        sample.row, sample.col
                    ),
                });
            }
        }
        if !required_coords.is_subset(&seen_coords) {
            return Err(AdapterError::ConsensusRule {
                rule: "DA samples omit required Fiat-Shamir challenge coordinates".into(),
            });
        }

        // 4. Verify stake-weighted > 2/3 slashable DA committee attestation.
        let (members, total_stake) = committee_by_key(pinned)?;
        let seen_signers = header_signers(
            &self.network,
            header,
            &pinned.namespace_id,
            &bundle.signatures,
            &members,
        )?;
        let all_pq = seen_signers
            .iter()
            .all(|key| members.get(key).is_some_and(|m| !m.pq_pubkey.is_empty()));
        let signed_stake = weight_of(&seen_signers, &members);
        if !crate::consensus::quorum_math::has_strict_two_thirds(signed_stake, total_stake) {
            return Err(AdapterError::ConsensusRule {
                rule: format!(
                    "DA committee signed stake {signed_stake}/{total_stake} does not exceed 2/3"
                ),
            });
        }

        let required_signers =
            min_signers_for_quorum(pinned.members.iter().map(|m| m.voting_weight), total_stake);
        let scheme = if all_pq {
            ObservedScheme::Scheme(SchemeId::BURNED_0102)
        } else {
            ObservedScheme::Scheme(SchemeId::ED25519)
        };
        let att = FinalityAttestation {
            adapter: self.descriptor.id,
            domain: DomainKey::from_parts(&self.descriptor.id, &evidence.network),
            height: header.height,
            state_root: ns_proof.blob_commitment,
            finalized_at: header.height,
            time_unit: TimeUnit::Height,
            security: SecurityBacking::SignatureSet {
                scheme,
                signers: seen_signers.len() as u64,
                required: required_signers,
                total_weight: total_stake,
                slashable: true,
            },
            evidence_digest: evidence.digest(),
            adapter_version: self.descriptor.adapter_version,
            evidence_version: evidence.evidence_version,
            attested_block_hash: Some(header.data_root),
            attested_event_root: None,
            attested_tx_root: Some(ns_proof.blob_commitment),
        };
        Ok((att, all_pq))
    }
}

impl ExternalFinalityAdapter for DataAvailabilityAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        self.descriptor.clone()
    }

    /// A block may hold several blobs of the pinned namespace, and the
    /// submitter picks one. Only another data square contradicts.
    fn contradicts(&self, accepted: &FinalityAttestation, second: &FinalityAttestation) -> bool {
        accepted.attested_block_hash != second.attested_block_hash
    }

    fn has_pinned_trust_anchor(&self) -> bool {
        self.pinned.is_some()
    }

    fn verify(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, AdapterError> {
        self.verify_inner(evidence, policy).map(|(att, _)| att)
    }

    fn verify_observed(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
        observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityAttestation, AdapterError> {
        let (att, all_pq) = self.verify_inner(evidence, policy)?;
        observer.observe(ObservedScheme::Proof(AssumptionClass::Hash));
        observer.observe(ObservedScheme::Scheme(SchemeId::ED25519));
        if all_pq {
            observer.observe(ObservedScheme::Scheme(SchemeId::BURNED_0102));
        }
        Ok(att)
    }

    fn fault_probes(&self) -> Vec<FaultProbe> {
        let sig_tail_offset = self
            .golden
            .as_ref()
            .map_or(32, |g| g.payload.len().saturating_sub(16));
        vec![
            FaultProbe {
                name: "refuses unknown DA evidence version".into(),
                patch: BytePatch::EvidenceVersion { value: 7 },
                expect: ExpectedRefusal::Kind(RefusalKind::UnsupportedEvidenceVersion),
            },
            FaultProbe {
                name: "refuses foreign DA network".into(),
                patch: BytePatch::Network {
                    value: format!("{}-other", self.network),
                },
                expect: ExpectedRefusal::Kind(RefusalKind::ConsensusRule),
            },
            FaultProbe {
                name: "refuses mismatched declared DA height".into(),
                patch: BytePatch::DeclaredHeight { value: u64::MAX },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "refuses mismatched declared blob commitment".into(),
                patch: BytePatch::DeclaredRoot { value: [0xDD; 32] },
                expect: ExpectedRefusal::Kind(RefusalKind::DeclarationMismatch),
            },
            FaultProbe {
                name: "refuses truncated DA payload".into(),
                patch: BytePatch::TruncatePayload { keep: 5 },
                expect: ExpectedRefusal::Kind(RefusalKind::Malformed),
            },
            FaultProbe {
                name: "refuses corrupted DA magic".into(),
                patch: BytePatch::InPayload {
                    offset: 0,
                    bytes: b"BADMAGIC".to_vec(),
                },
                expect: ExpectedRefusal::Kind(RefusalKind::Malformed),
            },
            FaultProbe {
                name: "refuses corrupted DA committee signature".into(),
                patch: BytePatch::InPayload {
                    offset: sig_tail_offset,
                    bytes: vec![0x5A; 8],
                },
                expect: ExpectedRefusal::Kind(RefusalKind::Crypto),
            },
        ]
    }

    fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
        self.golden.clone()
    }
}

/// Where one cell of a square opens under one axis: the share digest, the root
/// of the row or column it sits in, and the two Merkle branches up to the
/// header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaCellOpening {
    pub share_digest: Hash32,
    pub axis_root: Hash32,
    pub share_to_axis_branch: Vec<Hash32>,
    pub axis_to_header_branch: Vec<Hash32>,
}

/// What a DA committee can be convicted of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaFaultKind {
    /// Members signed two data roots at one height.
    HeaderEquivocation {
        conflicting_header: DaHeader,
        conflicting_signatures: Vec<DaAttestationSig>,
    },
    /// A certified square names two different shares in the cell `(row, col)`:
    /// one under its row root, another under its column root.
    AxisCellMismatch {
        row: u16,
        col: u16,
        in_row: DaCellOpening,
        in_col: DaCellOpening,
    },
}

/// A DA committee's fault: a header, the committee signatures over it, and
/// what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaFaultProof {
    pub header: DaHeader,
    pub signatures: Vec<DaAttestationSig>,
    pub kind: DaFaultKind,
}

/// Whom a [`DaFaultProof`] convicts, and the weight they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaFault {
    pub height: u64,
    pub offenders: Vec<[u8; 32]>,
    pub weight: u128,
}

/// The pinned committee by key, and its total weight.
fn committee_by_key(
    pinned: &PinnedDaCommittee,
) -> Result<(BTreeMap<[u8; 32], &DaCommitteeMember>, u128), AdapterError> {
    let refuse = |rule: &str| {
        Err(AdapterError::ConsensusRule {
            rule: rule.to_string(),
        })
    };
    if pinned.members.is_empty() || pinned.members.len() > MAX_DA_COMMITTEE {
        return refuse("pinned DA committee size outside valid bounds");
    }
    let mut members = BTreeMap::new();
    let mut total = 0u128;
    for member in &pinned.members {
        if member.ed25519_pubkey == [0u8; 32] || member.voting_weight == 0 {
            return refuse("pinned DA committee has zero pubkey or zero voting_weight");
        }
        if members.insert(member.ed25519_pubkey, member).is_some() {
            return refuse("pinned DA committee contains duplicate pubkey");
        }
        // 512 weights of 64 bits cannot overflow 128.
        total = total.saturating_add(u128::from(member.voting_weight));
    }
    Ok((members, total))
}

/// Whether the header's data root is the one its axis commitments derive, over
/// a square this family knows.
fn check_header(header: &DaHeader, min_square_size: u16) -> Result<(), AdapterError> {
    if header.square_size < min_square_size.max(2)
        || header.square_size > MAX_DA_SQUARE_SIZE
        || !header.square_size.is_power_of_two()
    {
        return Err(AdapterError::ConsensusRule {
            rule: format!(
                "DA square_size {} invalid or below minimum {min_square_size}",
                header.square_size
            ),
        });
    }
    let derived = compute_da_data_root(
        header.square_size,
        &header.nmt_roots_root,
        &header.row_roots_root,
        &header.col_roots_root,
    );
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        header.data_root.as_slice(),
        derived.as_slice(),
    )) {
        return Ok(());
    }
    Err(AdapterError::ConsensusRule {
        rule: "DA header data_root does not match NMT and row/column axis commitments".into(),
    })
}

/// The members whose signature over `header` stands. One bad signature refuses
/// the whole list.
fn header_signers(
    network: &str,
    header: &DaHeader,
    namespace_id: &Hash32,
    signatures: &[DaAttestationSig],
    members: &BTreeMap<[u8; 32], &DaCommitteeMember>,
) -> Result<BTreeSet<[u8; 32]>, AdapterError> {
    if signatures.is_empty() || signatures.len() > MAX_DA_COMMITTEE {
        return Err(AdapterError::ConsensusRule {
            rule: "DA committee signature count invalid".into(),
        });
    }
    let vote = da_header_sign_bytes(network, header, namespace_id);
    let mut signers = BTreeSet::new();
    for sig in signatures {
        if !signers.insert(sig.signer_pubkey) {
            return Err(AdapterError::ConsensusRule {
                rule: "duplicate DA committee signature".into(),
            });
        }
        let Some(member) = members.get(&sig.signer_pubkey) else {
            return Err(AdapterError::ConsensusRule {
                rule: "DA signature from non-committee key".into(),
            });
        };
        crate::crypto::primitives::verify_signature(&vote, &sig.ed25519_sig, &sig.signer_pubkey)
            .map_err(|_| AdapterError::Crypto {
                what: "DA committee Ed25519 signature invalid".into(),
            })?;
        if member.pq_pubkey.is_empty() {
            // A classical member signs with Ed25519 alone; co-signature bytes
            // it did not need would make one attestation encode two ways.
            if !sig.pq_sig.is_empty() {
                return Err(AdapterError::Crypto {
                    what: "DA committee signature carries a co-signature its member has no key for"
                        .into(),
                });
            }
            continue;
        }
        if sig.pq_sig.is_empty() {
            return Err(AdapterError::Crypto {
                what:
                    "DA committee member requires mandatory disabled signature profile co-signature"
                        .into(),
            });
        }
        crate::crypto::primitives::DisabledSignatureProfile::verify(
            &member.pq_pubkey,
            crate::crypto::ctx::CROSS_DOMAIN_V1,
            &vote,
            &sig.pq_sig,
        )
        .map_err(|_| AdapterError::Crypto {
            what: "DA committee disabled signature profile co-signature invalid".into(),
        })?;
    }
    Ok(signers)
}

/// The weight `signers` hold in the committee.
fn weight_of<'a>(
    signers: impl IntoIterator<Item = &'a [u8; 32]>,
    members: &BTreeMap<[u8; 32], &DaCommitteeMember>,
) -> u128 {
    signers
        .into_iter()
        .filter_map(|key| members.get(key))
        .fold(0u128, |sum, member| {
            sum.saturating_add(u128::from(member.voting_weight))
        })
}

/// Whether `proof` convicts the pinned committee.
///
/// Two headers at one height convict every member that signed both, however
/// little weight it holds. A square that disagrees with itself convicts only
/// a quorum: fewer signatures certify nothing, so nobody was told anything.
///
/// # Errors
///
/// [`AdapterError`] when a header, a signature or a Merkle branch does not
/// stand, or when what stands is no fault.
pub fn adjudicate_da_fault(
    network: &str,
    pinned: &PinnedDaCommittee,
    proof: &DaFaultProof,
) -> Result<DaFault, AdapterError> {
    let refuse = |rule: &str| {
        Err(AdapterError::ConsensusRule {
            rule: rule.to_string(),
        })
    };
    let (members, total) = committee_by_key(pinned)?;
    let header = &proof.header;
    check_header(header, pinned.min_square_size)?;
    let signers = header_signers(
        network,
        header,
        &pinned.namespace_id,
        &proof.signatures,
        &members,
    )?;
    let offenders: Vec<[u8; 32]> = match &proof.kind {
        DaFaultKind::HeaderEquivocation {
            conflicting_header,
            conflicting_signatures,
        } => {
            if conflicting_header.height != header.height {
                return refuse("two DA headers of two heights are no equivocation");
            }
            if conflicting_header.data_root == header.data_root {
                return refuse("both DA headers commit to one data root");
            }
            check_header(conflicting_header, pinned.min_square_size)?;
            let second = header_signers(
                network,
                conflicting_header,
                &pinned.namespace_id,
                conflicting_signatures,
                &members,
            )?;
            let both: Vec<[u8; 32]> = signers.intersection(&second).copied().collect();
            if both.is_empty() {
                return refuse("no DA committee member signed both headers");
            }
            both
        }
        DaFaultKind::AxisCellMismatch {
            row,
            col,
            in_row,
            in_col,
        } => {
            let depth = header.square_size.trailing_zeros() as usize;
            let opens = |cell: &DaCellOpening, axis: u16, at: u16, root: &Hash32| {
                verify_axis_branch(
                    &cell.share_digest,
                    at,
                    depth,
                    &cell.share_to_axis_branch,
                    &cell.axis_root,
                ) && verify_axis_branch(
                    &cell.axis_root,
                    axis,
                    depth,
                    &cell.axis_to_header_branch,
                    root,
                )
            };
            if !opens(in_row, *row, *col, &header.row_roots_root)
                || !opens(in_col, *col, *row, &header.col_roots_root)
            {
                return refuse("a DA cell opening does not lead to the header");
            }
            if in_row.share_digest == in_col.share_digest {
                return refuse("the DA row and column agree on the cell");
            }
            if !crate::consensus::quorum_math::has_strict_two_thirds(
                weight_of(&signers, &members),
                total,
            ) {
                return refuse("the DA header is not certified, so it states nothing");
            }
            signers.into_iter().collect()
        }
    };
    Ok(DaFault {
        height: header.height,
        weight: weight_of(&offenders, &members),
        offenders,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::cross_domain::external::selftest::admit;
    use crate::crypto::facts::CryptoFacts;
    use crate::crypto::primitives::KeyPair;

    fn da_2x2_fixture() -> (
        PinnedDaCommittee,
        DaAvailabilityEvidence,
        RawConsensusEvidence,
    ) {
        let ns_target = [0x20; 32];
        let ns_hi = [0x40; 32];
        let blob = [0xAB; 32];

        // Row 0 is an NMT of 2 leaves: (ns_target, blob) at leaf 0 and (ns_hi, [0xCD; 32]) at leaf 1.
        let nmt_l0 = hash_nmt_leaf(&ns_target, &blob);
        let nmt_l1 = hash_nmt_leaf(&ns_hi, &[0xCD; 32]);
        let (_, _, nmt_row0_root) =
            hash_nmt_node((&ns_target, &ns_target, &nmt_l0), (&ns_hi, &ns_hi, &nmt_l1))
                .expect("ordered nmt");

        // Consistent 2x2 square where row 0's share digests ARE the NMT leaf
        // digests `[nmt_l0, nmt_l1]` and row 1 carries parity shares `[nmt_r10, nmt_r11]`,
        // so every (row, col) opens along both row/column share axes AND NMT roots.
        let ns_parity = [0x80; 32];
        let s00 = nmt_l0;
        let s01 = nmt_l1;
        let s10 = hash_nmt_leaf(&ns_parity, &[0x21; 32]);
        let s11 = hash_nmt_leaf(&ns_parity, &[0x22; 32]);
        let (_, _, nmt_row1_root) = hash_nmt_node(
            (&ns_parity, &ns_parity, &s10),
            (&ns_parity, &ns_parity, &s11),
        )
        .expect("ordered parity nmt");
        let nmt_roots_root = hash_da_axis_node(&nmt_row0_root, &nmt_row1_root);

        let row0 = hash_da_axis_node(&s00, &s01);
        let row1 = hash_da_axis_node(&s10, &s11);
        let col0 = hash_da_axis_node(&s00, &s10);
        let col1 = hash_da_axis_node(&s01, &s11);
        let row_roots_root = hash_da_axis_node(&row0, &row1);
        let col_roots_root = hash_da_axis_node(&col0, &col1);
        let data_root = compute_da_data_root(2, &nmt_roots_root, &row_roots_root, &col_roots_root);

        let header = DaHeader {
            height: 500,
            time_secs: 1_700_050_000,
            square_size: 2,
            nmt_roots_root,
            row_roots_root,
            col_roots_root,
            data_root,
        };
        let namespace_proof = DaNamespaceProof {
            row_index: 0,
            leaf_index: 0,
            blob_commitment: blob,
            nmt_siblings: vec![NmtSibling {
                min_ns: ns_hi,
                max_ns: ns_hi,
                digest: nmt_l1,
            }],
            row_root: nmt_row0_root,
            nmt_row_axis_branch: vec![nmt_row1_root],
            share_row_root: row0,
            share_to_row_branch: vec![s01],
            row_axis_branch: vec![row1],
            share_col_root: col0,
            share_to_col_branch: vec![s10],
            col_axis_branch: vec![col1],
        };
        let grid = [[s00, s01], [s10, s11]];
        let row_roots = [row0, row1];
        let col_roots = [col0, col1];
        let open_cell = |r: u16, c: u16| -> DaShareSample {
            let ri = usize::from(r);
            let ci = usize::from(c);
            DaShareSample {
                row: r,
                col: c,
                share_digest: grid[ri][ci],
                row_root: row_roots[ri],
                share_to_row_branch: vec![grid[ri][ci ^ 1]],
                row_to_axis_branch: vec![row_roots[ri ^ 1]],
                col_root: col_roots[ci],
                share_to_col_branch: vec![grid[ri ^ 1][ci]],
                col_to_axis_branch: vec![col_roots[ci ^ 1]],
            }
        };
        let required =
            derive_das_sample_coordinates("celestia-mainnet", &data_root, &ns_target, &blob, 2, 2)
                .expect("derive Fiat-Shamir DAS coordinates");
        let samples: Vec<DaShareSample> = required.iter().map(|&(r, c)| open_cell(r, c)).collect();

        let mut members = Vec::new();
        let mut sigs = Vec::new();
        let vote = da_header_sign_bytes("celestia-mainnet", &header, &ns_target);
        for i in 0..3 {
            let ek = KeyPair::from_seed(&[0xD0 + i; 32]).expect("keypair");
            let pub32 = ek.public_key_bytes();
            members.push(DaCommitteeMember {
                ed25519_pubkey: pub32,
                voting_weight: 100,
                // The post-quantum co-signature profile is retired.
                pq_pubkey: Vec::new(),
            });
            if i < 3 {
                sigs.push(DaAttestationSig {
                    signer_pubkey: pub32,
                    ed25519_sig: ek.sign(&vote).to_vec(),
                    pq_sig: Vec::new(),
                });
            }
        }
        let pinned = PinnedDaCommittee {
            namespace_id: ns_target,
            min_samples: 2,
            min_square_size: 2,
            members,
        };
        let bundle = DaAvailabilityEvidence {
            header: header.clone(),
            namespace_proof,
            samples,
            signatures: sigs,
        };
        let ev = RawConsensusEvidence {
            adapter: AdapterId::from_name(ADAPTER_NAME),
            evidence_version: EVIDENCE_VERSION,
            network: "celestia-mainnet".into(),
            payload: encode_da_evidence(&bundle).expect("encode"),
            declared_height: header.height,
            declared_root: blob,
            submitter: Address::from([0x07; 32]),
        };
        (pinned, bundle, ev)
    }

    #[test]
    fn da_sampling_passes_selftest_and_refuses_duplicate_coords_and_nmt_disorder() {
        let (pinned, bundle, golden) = da_2x2_fixture();
        let adapter = DataAvailabilityAdapter::new("celestia-mainnet", Some(pinned))
            .with_golden(golden.clone());
        let policy = VerificationPolicy::strict(505);

        let report = admit(&adapter, &policy);
        assert!(report.admitted, "DA selftest report: {report:?}");
        assert_eq!(report.passed(), 7);

        let mut facts = CryptoFacts::new();
        let att = adapter
            .verify_observed(&golden, &policy, &mut facts)
            .expect("verify golden DA");
        assert_eq!(att.height, 500);
        assert_eq!(att.state_root, [0xAB; 32]);
        assert_eq!(att.attested_tx_root, Some([0xAB; 32]));
        assert_eq!(att.attested_event_root, None);
        // A second blob of one data square is no lie about the first.
        let mut other_blob = att.clone();
        other_blob.state_root = [0xAC; 32];
        other_blob.attested_tx_root = Some([0xAC; 32]);
        assert!(!adapter.contradicts(&att, &other_blob));
        other_blob.attested_block_hash = Some([0xAD; 32]);
        assert!(adapter.contradicts(&att, &other_blob));
        assert_eq!(facts.count(ObservedScheme::Proof(AssumptionClass::Hash)), 1);
        assert_eq!(facts.count(ObservedScheme::Scheme(SchemeId::ED25519)), 1);
        assert_eq!(
            facts.count(ObservedScheme::Scheme(SchemeId::BURNED_0102)),
            0
        );

        // Duplicate (row, col) sample coordinate cannot satisfy min_samples = 2.
        let mut dup = bundle.clone();
        dup.samples = vec![dup.samples[0].clone(), dup.samples[0].clone()];
        let mut dup_ev = golden.clone();
        dup_ev.payload = encode_da_evidence(&dup).expect("encode");
        assert!(matches!(
            adapter.verify(&dup_ev, &policy),
            Err(AdapterError::ConsensusRule { .. })
        ));

        // Out-of-order right NMT sibling (`min_ns < target_ns`) must fail monotonicity.
        let mut bad_nmt = bundle.clone();
        bad_nmt.namespace_proof.nmt_siblings[0].min_ns = [0x01; 32];
        bad_nmt.namespace_proof.nmt_siblings[0].max_ns = [0x02; 32];
        let mut bad_nmt_ev = golden.clone();
        bad_nmt_ev.payload = encode_da_evidence(&bad_nmt).expect("encode");
        assert!(matches!(
            adapter.verify(&bad_nmt_ev, &policy),
            Err(AdapterError::ConsensusRule { .. })
        ));

        // Forgery: a co-signature in the retired post-quantum profile on a
        // classical member is refused, not ignored.
        let mut extra_pq = bundle.clone();
        extra_pq.signatures[0].pq_sig = vec![0x24; 4_627];
        let mut extra_ev = golden.clone();
        extra_ev.payload = encode_da_evidence(&extra_pq).expect("encode");
        assert!(adapter.verify(&extra_ev, &policy).is_err());

        // Forgery: substituting valid dual-axis openings at prover-chosen
        // coordinates that omit a required Fiat-Shamir challenge coordinate is refused.
        let required: BTreeSet<(u16, u16)> =
            bundle.samples.iter().map(|s| (s.row, s.col)).collect();
        let unchallenged = (0..2u16)
            .flat_map(|r| (0..2u16).map(move |c| (r, c)))
            .find(|coord| !required.contains(coord))
            .expect("2x2 square with 2 samples leaves 2 unchallenged coordinates");
        // Reconstruct a cryptographically valid dual-axis opening for `unchallenged`.
        let nmt_l0 = hash_nmt_leaf(&[0x10; 32], &[0xAB; 32]);
        let nmt_l1 = hash_nmt_leaf(&[0x40; 32], &[0xCD; 32]);
        let s10 = hash_nmt_leaf(&[0x80; 32], &[0x21; 32]);
        let s11 = hash_nmt_leaf(&[0x80; 32], &[0x22; 32]);
        let grid = [[nmt_l0, nmt_l1], [s10, s11]];
        let row_roots = [
            hash_da_axis_node(&nmt_l0, &nmt_l1),
            hash_da_axis_node(&s10, &s11),
        ];
        let col_roots = [
            hash_da_axis_node(&nmt_l0, &s10),
            hash_da_axis_node(&nmt_l1, &s11),
        ];
        let (ur, uc) = unchallenged;
        let (uri, uci) = (usize::from(ur), usize::from(uc));
        let mut cherry_picked = bundle;
        cherry_picked.samples[0] = DaShareSample {
            row: ur,
            col: uc,
            share_digest: grid[uri][uci],
            row_root: row_roots[uri],
            share_to_row_branch: vec![grid[uri][uci ^ 1]],
            row_to_axis_branch: vec![row_roots[uri ^ 1]],
            col_root: col_roots[uci],
            share_to_col_branch: vec![grid[uri ^ 1][uci]],
            col_to_axis_branch: vec![col_roots[uci ^ 1]],
        };
        let mut cherry_ev = golden.clone();
        cherry_ev.payload = encode_da_evidence(&cherry_picked).expect("encode");
        assert!(matches!(
            adapter.verify(&cherry_ev, &policy),
            Err(AdapterError::ConsensusRule { .. })
        ));

        // trailing garbage after bounded bincode body is rejected.
        let mut trailing_ev = golden;
        trailing_ev.payload.push(0x99);
        assert!(matches!(
            adapter.verify(&trailing_ev, &policy),
            Err(AdapterError::Malformed { .. })
        ));
    }

    #[test]
    fn da_sampling_refuses_unsampled_blob_cell_column_axis_split() {
        let (pinned, mut bundle, mut ev) = da_2x2_fixture();
        let adapter = DataAvailabilityAdapter::new("celestia-mainnet", Some(pinned));
        let policy = VerificationPolicy::strict(505);

        // Corrupt the column commitment branch of the namespace blob cell while
        // keeping its NMT branch and row-axis branch completely intact.
        bundle.namespace_proof.share_to_col_branch[0][0] ^= 0xFF;
        ev.payload = encode_da_evidence(&bundle).expect("encode");
        assert!(matches!(
            adapter.verify(&ev, &policy),
            Err(AdapterError::ConsensusRule { .. })
        ));
    }

    const NETWORK: &str = "celestia-mainnet";

    /// The header of a 2x2 square, given the root of its rows and of its
    /// columns, signed by the committee members `who`.
    fn signed_header(
        rows: &Hash32,
        cols: &Hash32,
        who: &[u8],
    ) -> (DaHeader, Vec<DaAttestationSig>) {
        let nmt = [0x51; 32];
        let header = DaHeader {
            height: 500,
            time_secs: 1_700_050_000,
            square_size: 2,
            nmt_roots_root: nmt,
            row_roots_root: *rows,
            col_roots_root: *cols,
            data_root: compute_da_data_root(2, &nmt, rows, cols),
        };
        let signatures = sign_as(&header, who);
        (header, signatures)
    }

    fn sign_as(header: &DaHeader, who: &[u8]) -> Vec<DaAttestationSig> {
        let vote = da_header_sign_bytes(NETWORK, header, &[0x20; 32]);
        who.iter()
            .map(|i| {
                let key = KeyPair::from_seed(&[0xD0 + i; 32]).expect("keypair");
                DaAttestationSig {
                    signer_pubkey: key.public_key_bytes(),
                    ed25519_sig: key.sign(&vote).to_vec(),
                    pq_sig: Vec::new(),
                }
            })
            .collect()
    }

    /// Two headers of the fixture's committee at height 500: one signed by
    /// `first`, one with other rows signed by `second`.
    pub(crate) fn two_roots(first: &[u8], second: &[u8]) -> DaFaultProof {
        let (header, signatures) = signed_header(&[1; 32], &[2; 32], first);
        let (conflicting_header, conflicting_signatures) =
            signed_header(&[3; 32], &[2; 32], second);
        DaFaultProof {
            header,
            signatures,
            kind: DaFaultKind::HeaderEquivocation {
                conflicting_header,
                conflicting_signatures,
            },
        }
    }

    /// A 2x2 square signed by `who` whose rows name another share in the cell
    /// (1, 0) than its columns do.
    pub(crate) fn split_square(who: &[u8]) -> DaFaultProof {
        let share = |n: u8| [n; 32];
        // The columns see [[a, b], [c, d]]; the rows see `x` in place of `c`.
        let (a, b, c, d, x) = (share(10), share(11), share(12), share(13), share(14));
        let rows = [hash_da_axis_node(&a, &b), hash_da_axis_node(&x, &d)];
        let cols = [hash_da_axis_node(&a, &c), hash_da_axis_node(&b, &d)];
        let (header, signatures) = signed_header(
            &hash_da_axis_node(&rows[0], &rows[1]),
            &hash_da_axis_node(&cols[0], &cols[1]),
            who,
        );
        DaFaultProof {
            header,
            signatures,
            kind: DaFaultKind::AxisCellMismatch {
                row: 1,
                col: 0,
                in_row: DaCellOpening {
                    share_digest: x,
                    axis_root: rows[1],
                    share_to_axis_branch: vec![d],
                    axis_to_header_branch: vec![rows[0]],
                },
                in_col: DaCellOpening {
                    share_digest: c,
                    axis_root: cols[0],
                    share_to_axis_branch: vec![a],
                    axis_to_header_branch: vec![cols[1]],
                },
            },
        }
    }

    fn convict(proof: &DaFaultProof) -> Result<DaFault, String> {
        let (pinned, _, _) = da_2x2_fixture();
        adjudicate_da_fault(NETWORK, &pinned, proof).map_err(|e| e.to_string())
    }

    #[test]
    fn two_data_roots_at_one_height_convict_whoever_signed_both() {
        let key = |i: u8| {
            KeyPair::from_seed(&[0xD0 + i; 32])
                .expect("keypair")
                .public_key_bytes()
        };
        let fault = convict(&two_roots(&[0, 2], &[1, 2])).expect("member 2 signed both");
        assert_eq!(fault.offenders, vec![key(2)]);
        assert_eq!((fault.height, fault.weight), (500, 100));

        let refused = convict(&two_roots(&[0], &[1])).expect_err("nobody signed both");
        assert!(refused.contains("signed both"), "{refused}");

        // The same square signed twice, the second time with another clock.
        let mut resigned = two_roots(&[2], &[2]);
        let mut later = resigned.header.clone();
        later.time_secs += 1;
        resigned.kind = DaFaultKind::HeaderEquivocation {
            conflicting_signatures: sign_as(&later, &[2]),
            conflicting_header: later,
        };
        let refused = convict(&resigned).expect_err("one data root is no contradiction");
        assert!(refused.contains("one data root"), "{refused}");

        let mut next = two_roots(&[2], &[2]);
        if let DaFaultKind::HeaderEquivocation {
            conflicting_header,
            conflicting_signatures,
        } = &mut next.kind
        {
            conflicting_header.height += 1;
            *conflicting_signatures = sign_as(conflicting_header, &[2]);
        }
        let refused = convict(&next).expect_err("two heights are two blocks");
        assert!(refused.contains("two heights"), "{refused}");

        // A data root nobody can derive is no header, whoever signed it.
        let mut invented = two_roots(&[2], &[2]);
        invented.header.data_root = [9; 32];
        invented.signatures = sign_as(&invented.header, &[2]);
        let refused = convict(&invented).expect_err("an underived data root");
        assert!(refused.contains("data_root"), "{refused}");

        let refused = convict(&two_roots(&[2, 7], &[2])).expect_err("a stranger signed too");
        assert!(refused.contains("non-committee"), "{refused}");

        let mut extra = two_roots(&[2], &[2]);
        extra.signatures[0].pq_sig = vec![0x24; 4_627];
        let refused = convict(&extra).expect_err("a retired co-signature");
        assert!(refused.contains("no key for"), "{refused}");
    }

    #[test]
    fn a_square_that_disagrees_with_itself_convicts_only_a_quorum() {
        let fault = convict(&split_square(&[0, 1, 2])).expect("a certified split square");
        assert_eq!((fault.offenders.len(), fault.weight), (3, 300));

        // Two of three members are not more than two thirds: such a header
        // was never finality evidence, so it convicts nobody.
        let refused = convict(&split_square(&[0, 1])).expect_err("an uncertified header");
        assert!(refused.contains("not certified"), "{refused}");

        let cells = |proof: &mut DaFaultProof, change: &dyn Fn(&mut DaCellOpening)| {
            if let DaFaultKind::AxisCellMismatch { in_row, .. } = &mut proof.kind {
                change(in_row);
            }
        };
        let mut forged = split_square(&[0, 1, 2]);
        cells(&mut forged, &|cell| cell.share_digest = [77; 32]);
        let refused = convict(&forged).expect_err("a share the header does not hold");
        assert!(refused.contains("does not lead"), "{refused}");

        // The honest cell (1, 1) opens the same under both axes.
        let mut honest = split_square(&[0, 1, 2]);
        if let DaFaultKind::AxisCellMismatch {
            col,
            in_row,
            in_col,
            ..
        } = &mut honest.kind
        {
            *col = 1;
            let d = in_row.share_to_axis_branch[0];
            in_row.share_to_axis_branch = vec![in_row.share_digest];
            in_row.share_digest = d;
            *in_col = DaCellOpening {
                share_digest: d,
                axis_root: hash_da_axis_node(&[11; 32], &d),
                share_to_axis_branch: vec![[11; 32]],
                axis_to_header_branch: vec![in_col.axis_root],
            };
        }
        let refused = convict(&honest).expect_err("rows and columns agree on this cell");
        assert!(refused.contains("agree on the cell"), "{refused}");

        for (row, col) in [(2, 0), (1, 2)] {
            let mut outside = split_square(&[0, 1, 2]);
            if let DaFaultKind::AxisCellMismatch { row: r, col: c, .. } = &mut outside.kind {
                (*r, *c) = (row, col);
            }
            convict(&outside).expect_err("a cell outside the square");
        }
    }

    #[test]
    fn regression_skewed_stake_and_future_height() {
        use crate::domain::finality_proof_model::FinalityProofShape;

        let (mut pinned, mut bundle, mut ev) = da_2x2_fixture();
        // Skewed stake [800, 100, 100, 100] (800/1100 > 2/3) signed by validator 0 alone.
        pinned.members.first_mut().expect("member 0").voting_weight = 800;
        bundle.signatures.truncate(1);
        ev.payload = encode_da_evidence(&bundle).expect("encode skewed");

        let adapter = DataAvailabilityAdapter::new("celestia-mainnet", Some(pinned));
        let policy = VerificationPolicy::strict(505);
        let att = adapter
            .verify(&ev, &policy)
            .expect("single >2/3 DA validator verifies");
        FinalityProofShape::from_external_attestation(&adapter.descriptor(), &att)
            .expect("skewed >2/3 DA quorum must pass FinalityProofShape");

        // Future header.height > policy.now when policy.max_age > 0 must return Stale.
        let mut future_policy = policy;
        future_policy.max_age = 10;
        future_policy.now = bundle.header.height - 1;
        assert!(
            matches!(
                adapter.verify(&ev, &future_policy),
                Err(AdapterError::Stale {
                    age: 1,
                    max_age: 10
                })
            ),
            "future DA header height above policy.now must fail closed with AdapterError::Stale"
        );
    }

    /// The family's row of the shared adapter card.
    pub(crate) fn card() -> crate::tests::external_adapter_cards::Card {
        let (pinned, _, golden) = da_2x2_fixture();
        let policy = VerificationPolicy::strict(505);
        crate::tests::external_adapter_cards::Card {
            spec: crate::cross_domain::external::intake::AdapterSpec::DataAvailability {
                network: golden.network.clone(),
                committee: Some(pinned),
            },
            policy,
            golden,
        }
    }
}
