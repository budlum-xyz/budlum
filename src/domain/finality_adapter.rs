use crate::chain::finality::{FinalityCert, ValidatorSetSnapshot};
use crate::crypto::facts::{AssumptionClass, CryptoObserver, ObservedScheme};
use crate::crypto::scheme::SchemeId;
use crate::domain::finality_proof_model::{
    DepthClass, FinalityProofShape, QuorumClass, TrustAnchor, BINDS_BLOCK_HASH, BINDS_EVENT_ROOT,
    BINDS_HEIGHT, BINDS_PARENT_HASH, BINDS_STATE_ROOT, BINDS_TIMESTAMP, BINDS_TX_ROOT,
};
use crate::domain::types::{ConsensusDomain, DomainCommitment, DomainId, Hash32};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FinalityStatus {
    Pending {
        required_depth: u64,
        observed_depth: u64,
    },
    Finalized,
    Rejected(String),
}

/// Canonical header consumed by the bounded `PoW` light client.
///
/// The target header binds the commitment roots; descendant headers provide
/// Confirmation work. `difficulty_bits` is consensus data but is accepted only
/// Inside the range pinned in `ConsensusDomain::pow_parameters`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoWHeader {
    pub height: u64,
    pub parent_hash: Hash32,
    pub state_root: Hash32,
    pub tx_root: Hash32,
    pub event_root: Hash32,
    pub timestamp_ms: u128,
    pub nonce: u64,
    pub difficulty_bits: u32,
    /// The digest of the hub checkpoint echo this block carries
    /// ([`crate::domain::types::HubEcho::digest`]). Hashed only when present.
    #[serde(default)]
    pub hub_echo: Option<Hash32>,
}

impl PoWHeader {
    fn canonical_bytes(&self, domain_chain_id: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + 8 + 32 * 4 + 16 + 8 + 4);
        bytes.extend_from_slice(&domain_chain_id.to_le_bytes());
        bytes.extend_from_slice(&self.height.to_le_bytes());
        bytes.extend_from_slice(&self.parent_hash);
        bytes.extend_from_slice(&self.state_root);
        bytes.extend_from_slice(&self.tx_root);
        bytes.extend_from_slice(&self.event_root);
        bytes.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes.extend_from_slice(&self.difficulty_bits.to_le_bytes());
        // Appended only when present, tagged: a header without an echo
        // hashes as it did before the field existed.
        if let Some(echo) = &self.hub_echo {
            bytes.extend_from_slice(b"BDLM_POW_HUB_ECHO_V1");
            bytes.extend_from_slice(echo);
        }
        bytes
    }
}

/// A Bitcoin block header in consensus field order.
///
/// The wire image is exactly the 80 bytes Bitcoin hashes (version, previous
/// block hash, merkle root, time, bits, nonce, little-endian fixed fields);
/// `height` is carried alongside it because Budlum commitments bind a height
/// and a header window must be checked for contiguity against that height.
/// The hash is `SHA256d` of the wire image, compared against the compact
/// `bits` target as Bitcoin compares it: the digest read little-endian as an
/// integer must not exceed the target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BitcoinHeader {
    pub version: i32,
    /// The previous block hash in Bitcoin wire order (internal byte order).
    pub prev_hash: Hash32,
    pub merkle_root: Hash32,
    pub timestamp: u32,
    pub bits: u32,
    pub nonce: u32,
    pub height: u64,
}

impl BitcoinHeader {
    /// The exact 80 bytes Bitcoin commits to with `SHA256d`.
    fn wire_bytes(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_hash);
        out[36..68].copy_from_slice(&self.merkle_root);
        out[68..72].copy_from_slice(&self.timestamp.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    /// `SHA256d` of the wire image, in Bitcoin wire (internal) order.
    #[must_use]
    pub fn block_hash(&self) -> Hash32 {
        use sha2::{Digest, Sha256};
        let first = Sha256::digest(self.wire_bytes());
        let second = Sha256::digest(first);
        let mut out = [0u8; 32];
        out.copy_from_slice(&second);
        out
    }
}

/// Decode a compact `bits` target and the chainwork one header of that
/// difficulty is worth, both under Bitcoin's compact rules.
///
/// Returns the target as 32 big-endian bytes (so a byte-wise compare equals
/// the integer compare) and `floor(2^(280 - 8*size) / mantissa)` as the work,
/// saturating at `u128::MAX` for targets so hard the quotient cannot fit
/// (`size <= 19`). Saturation is deterministic and cannot be reached by a
/// header that did not meet its own verified target: `size <= 19` means the
/// target is at most `2^152`, and producing such a hash is the hard part of
/// proof-of-work itself. Refuses the cases Bitcoin refuses: the sign bit,
/// a zero mantissa, a size below 3 (sub-byte targets this adapter does not
/// carry) or above 32 (overflow past 256 bits).
pub(crate) fn decode_compact_bits(bits: u32) -> Option<([u8; 32], u128)> {
    let mantissa = bits & 0x00ff_ffff;
    let size = bits >> 24;
    if bits & 0x0080_0000 != 0 || mantissa == 0 || !(3..=32).contains(&size) {
        return None;
    }
    let mut target = [0u8; 32];
    let shift = size - 3;
    if shift > 29 {
        return None;
    }
    let mantissa_be = mantissa.to_be_bytes();
    let start = (32 - shift - 3) as usize;
    target[start..start + 3].copy_from_slice(&mantissa_be[1..4]);
    let k = 280 - i32::try_from(size).ok()? * 8;
    let work = if k >= 128 {
        u128::MAX
    } else {
        (1u128 << k) / u128::from(mantissa)
    };
    Some((target, work.max(1)))
}

/// The number of leading zero bits a 32-byte big-endian target demands of a
/// hash that does not exceed it: `256 - target.bit_length()`. Used to bound
/// every header's difficulty inside the range the domain registered.
pub(crate) fn target_leading_zero_bits(target: &[u8; 32]) -> u32 {
    let mut leading = 0u32;
    for byte in target {
        if *byte == 0 {
            leading += 8;
        } else {
            leading += byte.leading_zeros();
            break;
        }
    }
    leading
}

/// Calculate a header hash with the immutable hash scheme registered for the
/// source domain. A custom scheme has no hash rule the hub knows, so it is
/// refused.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn hash_pow_header(
    domain: &ConsensusDomain,
    header: &PoWHeader,
) -> Result<Hash32, FinalityError> {
    use crate::domain::types::RootScheme;
    use sha2::{Digest, Sha256};

    let encoded = header.canonical_bytes(domain.domain_chain_id);
    match &domain.block_hash_scheme {
        RootScheme::BudlumBlockV2 => Ok(crate::core::hash::hash_fields_bytes(&[
            b"BDLM_POW_HEADER_V1",
            &encoded,
        ])),
        RootScheme::Sha256 => {
            let digest = Sha256::digest(&encoded);
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            Ok(out)
        }
        RootScheme::Sha3_256 => {
            let digest = sha3::Sha3_256::digest(&encoded);
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            Ok(out)
        }
        RootScheme::Custom(name) => Err(FinalityError(format!(
            "PoW header-chain adapter does not implement custom hash scheme {name}"
        ))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FinalityProof {
    PoS {
        cert: FinalityCert,
        validator_snapshot: ValidatorSetSnapshot,
    },
    PoA {
        /// The KYC-approved authority set for this `PoA` domain (equal-weight, no
        /// Stake - `PoA` deliberately has no stake concept). Order-independent;
        /// Duplicates are ignored during verification.
        #[serde(default)]
        authorities: Vec<crate::core::address::Address>,
        /// Real ed25519 signatures over the commitment binding message, each by
        /// An authority (the authority's `Address` IS its ed25519 public key,
        /// Per the chain-wide convention). Replaces the former self-reported
        /// `signer_count`/`validator_count` (hardening).
        #[serde(default)]
        signatures: Vec<PoAAuthoritySignature>,
    },
    Bft {
        round: u64,
        commit_hash: Hash32,
        /// Real BFT commit certificate (BLS aggregate over the validator set),
        /// Verified cryptographically - replaces the former self-reported
        /// `signer_count`/`total_validators` (hardening).
        cert: FinalityCert,
        validator_snapshot: ValidatorSetSnapshot,
    },
    /// ZK finality: rather than carrying the raw STARK proof,
    /// This references a proof already submitted to, and cryptographically
    /// Verified by - the `ProofClaimRegistry` (via `submit_zk_proof`). This keeps
    /// A single source of truth for ZK verification and removes the two parallel
    /// Verification paths that audit flagged.
    ///
    /// - `domain_id` / `target_height`: the `ProofClaimKey` to look up.
    /// - `final_state_root`: must match BOTH the accepted claim's root AND the
    ///   Commitment's `state_root`, binding the proof to this specific commitment.
    Zk {
        domain_id: DomainId,
        target_height: u64,
        final_state_root: Hash32,
    },
    Raw(Vec<u8>),
    /// A target header followed by contiguous descendants. Appended to the
    /// Enum so existing bincode variant indices remain stable.
    PoWHeaderChain {
        headers: Vec<PoWHeader>,
    },
    /// `PoS` finality with the hash-signature half: the BLS certificate
    /// and, from every BLS signer, a lane signature (BUDL over SHAKE-256)
    /// under the lane key its snapshot entry registers, over the same
    /// checkpoint ([`domain_lane_message`]). Appended so earlier bincode
    /// indices stay stable.
    PoSPq {
        cert: FinalityCert,
        validator_snapshot: ValidatorSetSnapshot,
        lanes: Vec<crate::consensus::ldf::certificate::LaneAttestation>,
    },
    /// `PoA` finality with authority signatures: each authority signs with
    /// its fixed Ed25519 and ML-DSA-87 pair (context `BDLM/POA/V2`), and the
    /// registered set hash commits to every authority's key.
    PoAPq {
        authorities: Vec<PoAAuthorityKey>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// BFT finality with the post-quantum half, as [`Self::PoSPq`].
    BftPq {
        round: u64,
        commit_hash: Hash32,
        cert: FinalityCert,
        validator_snapshot: ValidatorSetSnapshot,
        lanes: Vec<crate::consensus::ldf::certificate::LaneAttestation>,
    },
    /// Bitcoin SPV finality: a window of Bitcoin headers, oldest first, whose
    /// first header binds the commitment and whose successors supply the
    /// confirmation work. Appended so earlier bincode variant indices stay
    /// stable; only a domain registered as `bitcoin-spv-v1` ever judges it.
    BitcoinSpv {
        headers: Vec<BitcoinHeader>,
    },
    /// DAG structural finality: two thirds of the domain's registered
    /// authorities vote on an anchor *derived* from the commitment and its
    /// parent, so the DAG position being finalized cannot be chosen by the
    /// submitter. Appended after [`Self::BitcoinSpv`] so earlier bincode
    /// variant indices stay stable.
    Dag {
        round: u64,
        anchor: Hash32,
        parent_anchor: Hash32,
        authorities: Vec<crate::core::address::Address>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// `PoH` structural finality: a hash ladder a verifier recomputes tick by
    /// tick, plus the authority quorum over a root that binds the ladder to the
    /// commitment.
    Poh {
        /// `chain[0]` is the domain's declared seed tick and
        /// `chain[i + 1] == H(BDLM_POH_TICK_V1 || chain[i])`.
        chain: Vec<Hash32>,
        authorities: Vec<crate::core::address::Address>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// `PoSpace` structural finality: a plot quality recomputed from a challenge
    /// derived from the commitment, the plot owner's signature over the
    /// commitment, and the authority quorum.
    Pospace {
        prover: crate::core::address::Address,
        plot_id: Hash32,
        quality_bits: u32,
        prover_signature: Vec<u8>,
        authorities: Vec<crate::core::address::Address>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// Post-quantum DAG structural finality: causal-anchor verification plus a
    /// (`Ed25519 + ML-DSA-87`) authority quorum bound
    /// via [`poa_pq_authority_set_hash`]. Appended after `Pospace` so existing
    /// bincode discriminants `0..=12` stay byte-exact.
    DagPq {
        round: u64,
        anchor: Hash32,
        parent_anchor: Hash32,
        authorities: Vec<PoAAuthorityKey>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// Post-quantum `PoH` structural finality: sequential `PoH` hash-ladder
    /// verification plus a (`Ed25519 + ML-DSA-87`) authority quorum.
    PohPq {
        chain: Vec<Hash32>,
        authorities: Vec<PoAAuthorityKey>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// Post-quantum `PoSpace` structural finality: recomputed plot quality, a
    /// (`Ed25519 + ML-DSA-87`) plot-owner signature bound to
    /// `prover` (a member of `authorities`), and a authority quorum.
    PospacePq {
        prover: crate::core::address::Address,
        plot_id: Hash32,
        quality_bits: u32,
        prover_signature: Vec<u8>,
        authorities: Vec<PoAAuthorityKey>,
        signatures: Vec<PoAAuthoritySignature>,
    },
    /// Aggregation-layer finality (Phase 4): references a verified
    /// `Claim::Prog` inside a finalized block's `MasterProof` (`ClaimFrame`).
    /// Appended after `PospacePq` (discriminant 16) so earlier bincode variant
    /// indices `0..=15` stay byte-exact across the stack.
    AggregatedProg {
        /// Registered state-transition program hash for this domain.
        program_hash: Hash32,
        /// Height of the predecessor state root.
        prev_height: u64,
        /// Predecessor state root.
        prev_state_root: Hash32,
        /// Digest of the verified `Claim::Prog` inside the block's `ClaimFrame`.
        claim_digest: Hash32,
    },
}

/// Why the authorities a domain names are no quorum of several parties, or
/// `None` when they are one. `admitted` is the live admission set of a
/// permissioned `PoA` domain: a member that was revoked or whose dossier
/// lapsed is no party.
pub(crate) fn lone_authority(
    authorities: &std::collections::BTreeSet<crate::core::address::Address>,
    admitted: Option<&std::collections::BTreeSet<crate::core::address::Address>>,
) -> Option<String> {
    let least = *crate::domain::quorum_keys::AUTHORITY_SET_SIZES.start();
    if authorities.len() < least {
        return Some(format!(
            "the domain names {} authorities, and a quorum of authorities takes {least} at least",
            authorities.len()
        ));
    }
    let live = admitted.map_or(authorities.len(), |set| {
        authorities.intersection(set).count()
    });
    (live < 2).then(|| {
        format!(
            "{live} of the domain's {} authorities is admitted now, and one alone is no quorum",
            authorities.len()
        )
    })
}

/// [`lone_authority`] for a set that votes with stake: too few validators, or
/// one that holds the quorum by itself.
pub(crate) fn lone_validator(set: &ValidatorSetSnapshot) -> Option<String> {
    let least = *crate::domain::quorum_keys::VALIDATOR_SET_SIZES.start();
    let validators: std::collections::BTreeSet<_> =
        set.validators.iter().map(|entry| entry.address).collect();
    if validators.len() < least {
        return Some(format!(
            "the domain names {} validators, and a quorum of validators takes {least} at least",
            validators.len()
        ));
    }
    let quorum = set.quorum_stake();
    set.validators
        .iter()
        .find(|entry| u128::from(entry.stake) >= quorum)
        .map(|entry| {
            format!(
                "validator {} holds the quorum of the domain's stake alone",
                entry.address
            )
        })
}

impl FinalityProof {
    /// Why the set behind this proof is no quorum of several parties, or
    /// `None`: the proof has one, or its finality rests on no signer set.
    ///
    /// A registered domain names its set by a hash, so the hub learns how
    /// many keys stand behind it with the first proof and not before.
    pub(crate) fn lone_signer(
        &self,
        admitted: Option<&std::collections::BTreeSet<crate::core::address::Address>>,
    ) -> Option<String> {
        match self {
            Self::PoA { authorities, .. }
            | Self::Dag { authorities, .. }
            | Self::Poh { authorities, .. }
            | Self::Pospace { authorities, .. } => {
                lone_authority(&authorities.iter().copied().collect(), admitted)
            }
            Self::PoAPq { authorities, .. }
            | Self::DagPq { authorities, .. }
            | Self::PohPq { authorities, .. }
            | Self::PospacePq { authorities, .. } => lone_authority(
                &authorities.iter().map(|key| key.authority).collect(),
                admitted,
            ),
            Self::PoS {
                validator_snapshot, ..
            }
            | Self::Bft {
                validator_snapshot, ..
            }
            | Self::PoSPq {
                validator_snapshot, ..
            }
            | Self::BftPq {
                validator_snapshot, ..
            } => lone_validator(validator_snapshot),
            Self::Zk { .. }
            | Self::Raw(_)
            | Self::PoWHeaderChain { .. }
            | Self::BitcoinSpv { .. }
            | Self::AggregatedProg { .. } => None,
        }
    }

    /// A quorum proof that carries only classical signatures: the BLS-only
    /// `PoS` and BFT certificates, the Ed25519-only `PoA` signatures, and the
    /// classical Ed25519 `Dag` / `Poh` / `Pospace` proofs. Mainnet refuses
    /// these and requires their peers with a post-quantum half (`PoSPq` and
    /// `BftPq` with lane signatures, `PoAPq`, `DagPq`, `PohPq`, `PospacePq`).
    #[must_use]
    pub const fn is_classical_only_quorum(&self) -> bool {
        matches!(
            self,
            Self::PoS { .. }
                | Self::Bft { .. }
                | Self::PoA { .. }
                | Self::Dag { .. }
                | Self::Poh { .. }
                | Self::Pospace { .. }
        )
    }

    /// The shape of this proof.
    ///
    /// This is a table over the enum, not a second verification: an adapter
    /// that disagrees with its own arm here is a finding about the table, and
    /// the tests below pin every arm.
    #[must_use]
    pub fn shape(&self) -> FinalityProofShape {
        match self {
            // A BLS certificate signs `(chain_id, epoch, height, hash)` and
            // nothing else, so it commits to the checkpoint height and hash it
            // was aggregated for and to no root. That is why the adapters refuse
            // a commitment carrying nonce writes under one.
            Self::PoS { .. } | Self::PoSPq { .. } | Self::Bft { .. } | Self::BftPq { .. } => {
                FinalityProofShape {
                    binds: BINDS_HEIGHT | BINDS_BLOCK_HASH,
                    quorum: QuorumClass::StakeWeighted,
                    trust_anchor: TrustAnchor::RegisteredSet,
                    depth: DepthClass::SingleBlock,
                }
            }
            // A PoA authority signs `poa_commit_signing_message`, which covers
            // the whole commitment, so an authority quorum binds every field a
            // header chain does. Equal-weight by design: the set is a list of
            // authorities, not a stake table.
            Self::PoA { .. } | Self::PoAPq { .. } => FinalityProofShape {
                binds: BINDS_HEIGHT
                    | BINDS_PARENT_HASH
                    | BINDS_BLOCK_HASH
                    | BINDS_STATE_ROOT
                    | BINDS_TX_ROOT
                    | BINDS_EVENT_ROOT
                    | BINDS_TIMESTAMP,
                quorum: QuorumClass::AuthorityWeighted,
                trust_anchor: TrustAnchor::RegisteredSet,
                depth: DepthClass::SingleBlock,
            },
            // A ZK claim binds the state root the accepted claim recorded. No
            // transaction root and no event root are covered, which is what
            // `CommitmentAttestation::for_kind` already encodes for Zk.
            Self::Zk { .. } => FinalityProofShape {
                binds: BINDS_HEIGHT | BINDS_STATE_ROOT,
                quorum: QuorumClass::ProofCarrying,
                trust_anchor: TrustAnchor::ProofCarrying,
                depth: DepthClass::ProofDelay,
            },
            // The DAG family signs the whole commitment (`poa_commit_signing_message`
            // is the tail of every one of its messages), so the structural half
            // and the agreement half both cover every field.
            Self::Dag { .. }
            | Self::DagPq { .. }
            | Self::Poh { .. }
            | Self::PohPq { .. }
            | Self::Pospace { .. }
            | Self::PospacePq { .. } => FinalityProofShape {
                binds: BINDS_HEIGHT
                    | BINDS_PARENT_HASH
                    | BINDS_BLOCK_HASH
                    | BINDS_STATE_ROOT
                    | BINDS_TX_ROOT
                    | BINDS_EVENT_ROOT
                    | BINDS_TIMESTAMP,
                quorum: QuorumClass::AuthorityWeighted,
                trust_anchor: TrustAnchor::RegisteredSet,
                depth: DepthClass::SingleBlock,
            },
            // A bounded header chain: the target header binds the roots and the
            // timestamp, the descendants supply the work.
            Self::PoWHeaderChain { .. } => FinalityProofShape {
                binds: BINDS_HEIGHT
                    | BINDS_PARENT_HASH
                    | BINDS_BLOCK_HASH
                    | BINDS_STATE_ROOT
                    | BINDS_TX_ROOT
                    | BINDS_EVENT_ROOT
                    | BINDS_TIMESTAMP,
                quorum: QuorumClass::WorkWeighted,
                trust_anchor: TrustAnchor::TrustedCheckpoint,
                depth: DepthClass::Confirmations,
            },
            // A Bitcoin header has no state root and no event root to bind: it
            // commits to its parent, its merkle root and its timestamp, and the
            // window around it supplies the chainwork.
            Self::BitcoinSpv { .. } => FinalityProofShape {
                binds: BINDS_HEIGHT
                    | BINDS_PARENT_HASH
                    | BINDS_BLOCK_HASH
                    | BINDS_TX_ROOT
                    | BINDS_TIMESTAMP,
                quorum: QuorumClass::WorkWeighted,
                trust_anchor: TrustAnchor::TrustedCheckpoint,
                depth: DepthClass::Confirmations,
            },
            // Aggregated `Claim::Prog` domain transition: the guest recomputes
            // `output_hash` over height, parent hash, block hash, state root,
            // tx root, event root, and timestamp inside `BudAir`.
            Self::AggregatedProg { .. } => FinalityProofShape {
                binds: BINDS_HEIGHT
                    | BINDS_PARENT_HASH
                    | BINDS_BLOCK_HASH
                    | BINDS_STATE_ROOT
                    | BINDS_TX_ROOT
                    | BINDS_EVENT_ROOT
                    | BINDS_TIMESTAMP,
                quorum: QuorumClass::ProofCarrying,
                trust_anchor: TrustAnchor::ProofCarrying,
                depth: DepthClass::ProofDelay,
            },
            // Raw bytes are refused by every adapter. The shape says so rather
            // than claiming a binding the bytes may not have.
            Self::Raw(_) => FinalityProofShape {
                binds: 0,
                quorum: QuorumClass::ProofCarrying,
                trust_anchor: TrustAnchor::ProofCarrying,
                depth: DepthClass::ProofDelay,
            },
        }
    }
}

/// A `PoA` authority with its key. The address is the Ed25519 half of the
/// key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoAAuthorityKey {
    pub authority: crate::core::address::Address,
    /// `AuthorityPublicKey::encode` of the authority's key.
    pub public_key: Vec<u8>,
}

/// The digest a `PoA` authority signs with its key.
#[must_use]
pub fn poa_commit_digest(
    chain_id: u64,
    domain_id: DomainId,
    commitment: &DomainCommitment,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[&poa_commit_signing_message(
        chain_id, domain_id, commitment,
    )])
}

/// The set hash a `PoA` domain with post-quantum authorities registers: the
/// same derivation as `poa_authority_set_hash` with each authority's key in
/// the entry's PQ key field.
///
/// # Errors
///
/// None today; the signature matches `poa_authority_set_hash`.
pub fn poa_pq_authority_set_hash(
    domain: &ConsensusDomain,
    authorities: &[PoAAuthorityKey],
) -> Result<Hash32, FinalityError> {
    use crate::chain::finality::ValidatorEntry;
    let entries: Vec<ValidatorEntry> = authorities
        .iter()
        .map(|key| ValidatorEntry {
            address: key.authority,
            stake: 1,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: key.public_key.clone(),
        })
        .collect();
    Ok(crate::domain::types::validator_set_commitment(
        b"bootstrap_validator_set_hash",
        domain.id,
        &crate::domain::types::RootScheme::Sha3_256,
        ValidatorSetSnapshot::compute_hash(&entries).as_bytes(),
    ))
}

/// The message a domain validator's lane key signs for a checkpoint: the
/// lane A tag, then the BLS checkpoint message of the certificate.
#[must_use]
pub fn domain_lane_message(cert: &FinalityCert) -> Vec<u8> {
    domain_checkpoint_lane_message(
        cert.chain_id,
        cert.epoch,
        cert.checkpoint_height,
        &cert.checkpoint_hash,
    )
}

/// [`domain_lane_message`] of a checkpoint whose certificate does not exist
/// yet: the producer reserves the one-time leaf for it before it signs.
#[must_use]
pub fn domain_checkpoint_lane_message(
    chain_id: u64,
    epoch: u64,
    checkpoint_height: u64,
    checkpoint_hash: &str,
) -> Vec<u8> {
    let mut message = vec![crate::consensus::ldf::sig::Lane::A.tag()];
    message.extend_from_slice(&crate::chain::finality::checkpoint_signing_message(
        chain_id,
        epoch,
        checkpoint_height,
        checkpoint_hash,
    ));
    message
}

/// Check the hash-signature half of a quorum proof.
///
/// Every BLS signer of the certificate must have a verified lane signature
/// over [`domain_lane_message`] under the lane key of its snapshot entry; an
/// attestation from anyone else, or a second one from the same signer, is
/// refused.
///
/// A lane key signs once per leaf and a domain commits every height, so a key
/// whose epoch window covers more than one block is refused: its member would
/// sign several blocks with one one-time key, and two such signatures let
/// anybody sign a third. The signature is the finality leaf of the block's
/// height; the other leaf of a height signs changes of the domain's set
/// ([`crate::domain::quorum_keys::SET_CHANGE_ROLE`]). The key's scheme must
/// still verify on this chain.
///
/// # Errors
///
/// A message naming the first missing, duplicate or invalid signature.
fn verify_lane_quorum(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    cert: &FinalityCert,
    snapshot: &ValidatorSetSnapshot,
    lanes: &[crate::consensus::ldf::certificate::LaneAttestation],
) -> Result<(), String> {
    use crate::consensus::ldf::sig::LaneKey;
    let signers = cert.signer_indices(snapshot.validators.len());
    if signers.is_empty() {
        return Err("the certificate names no signer".into());
    }
    let mut by_member = std::collections::BTreeMap::new();
    for att in lanes {
        if by_member.insert(att.member, &att.signature).is_some() {
            return Err("a signer attests twice".into());
        }
    }
    if by_member.len() != signers.len() {
        return Err(format!(
            "{} lane signatures for {} BLS signers",
            by_member.len(),
            signers.len()
        ));
    }
    let message = domain_lane_message(cert);
    for index in signers {
        let entry = snapshot
            .validators
            .get(index)
            .ok_or("a signer index is outside the snapshot")?;
        let signature = by_member
            .get(&entry.address.0)
            .ok_or_else(|| format!("signer {} has no lane signature", entry.address))?;
        let key = LaneKey::from_bytes(&entry.lane_key)
            .map_err(|_| format!("signer {} registers no lane key", entry.address))?;
        if !registry.scheme_verifies(key.scheme_id()) {
            return Err(format!(
                "signer {} registers a lane key of a scheme this chain no longer verifies",
                entry.address
            ));
        }
        let Some(map) = key
            .leaf_map()
            .filter(|map| map.window.0 == crate::domain::quorum_keys::DOMAIN_LANE_WINDOW)
        else {
            return Err(format!(
                "signer {} registers no lane A key that signs one domain block per leaf",
                entry.address
            ));
        };
        if !crate::domain::quorum_keys::signs_block_at(&map, cert.checkpoint_height) {
            return Err(format!(
                "signer {} has no block leaf for height {}: the domain needs a new set",
                entry.address, cert.checkpoint_height
            ));
        }
        key.verify(cert.checkpoint_height, &message, signature)
            .map_err(|_| format!("signer {} lane signature does not verify", entry.address))?;
    }
    Ok(())
}

/// A single `PoA` authority's ed25519 signature over a commitment binding message.
/// The `authority` address doubles as the ed25519 public key (chain-wide
/// Convention, same as block producers).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoAAuthoritySignature {
    pub authority: crate::core::address::Address,
    pub signature: Vec<u8>,
}

/// Canonical message a `PoA` authority signs to attest a commitment. Binds the
/// signature to the network (`chain_id`), the domain, the height, the block
/// hash, parent, sequence, timestamp, producer, roots and nonce writes: a quorum
/// captured over one commitment must not be replayable under a different
/// `state_root`/`tx_root`/`event_root` or an extended `state_updates` map, or
/// a fabricated external root can be anchored with a genuine set of signatures
/// - and a quorum collected on one network cannot be presented to another.
///
/// The chain id is not decoration: domain ids are small integers assigned by
/// permissionless registration, so two networks can both have a domain 7, and
/// without the chain id the same `(domain, height, hash)` triple would produce
/// the same message on both. The `_V5` tag is part of the domain separation: a
/// signature made under `_V1`-`_V4` (each of which lacked some of these
/// fields) does not verify here, so no pre-fix attestation can be replayed
/// against the chain- and commitment-metadata-bound verifier.
#[must_use]
pub(crate) fn poa_commit_signing_message(
    chain_id: u64,
    domain_id: DomainId,
    commitment: &DomainCommitment,
) -> Vec<u8> {
    // One argument per signed concept rather than twelve positional ones: the
    // commitment is exactly the record the message must cover, so passing the
    // record itself makes it impossible to sign one field and attest another.
    let DomainCommitment {
        domain_height,
        domain_block_hash,
        parent_domain_block_hash,
        sequence,
        timestamp_ms,
        producer,
        state_root,
        tx_root,
        event_root,
        state_updates,
        ..
    } = commitment;
    let mut msg = Vec::with_capacity(
        24 + 8 + 8 + 8 + 32 + 32 + 8 + 16 + 1 + 32 + 32 + 32 + 32 + 8 + state_updates.len() * 40,
    );
    msg.extend_from_slice(b"BUDLUM_POA_COMMIT_V5");
    msg.extend_from_slice(&chain_id.to_le_bytes());
    msg.extend_from_slice(&domain_id.to_le_bytes());
    msg.extend_from_slice(&domain_height.to_le_bytes());
    msg.extend_from_slice(domain_block_hash);
    msg.extend_from_slice(parent_domain_block_hash);
    msg.extend_from_slice(&sequence.to_le_bytes());
    msg.extend_from_slice(&timestamp_ms.to_le_bytes());
    match producer {
        Some(address) => {
            msg.push(1);
            msg.extend_from_slice(address.as_bytes());
        }
        None => msg.push(0),
    }
    msg.extend_from_slice(state_root);
    msg.extend_from_slice(tx_root);
    msg.extend_from_slice(event_root);
    // The nonce writes the commitment carries are consensus state: the
    // settlement door applies them to accounts on this chain. A digest that
    // did not cover them attested only the block hash, so a relayer could
    // append writes to an honestly signed commitment and they would land. The
    // map is a `BTreeMap`, so this order is canonical.
    msg.extend_from_slice(&(state_updates.len() as u64).to_le_bytes());
    for (address, nonce) in state_updates {
        msg.extend_from_slice(address.as_bytes());
        msg.extend_from_slice(&nonce.to_le_bytes());
    }
    msg
}

#[derive(Debug, Clone)]
pub struct FinalityError(pub String);

impl std::fmt::Display for FinalityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Finality error: {}", self.0)
    }
}

impl std::error::Error for FinalityError {}

pub trait DomainFinalityAdapter: Send + Sync {
    fn adapter_name(&self) -> &'static str;

    /// Judges `proof` for `commitment` under the scheme statuses of the chain
    /// that reads it. An adapter that verifies no post-quantum signature
    /// ignores the registry; one that does refuses a scheme the chain has
    /// retired, so production passes the chain's own registry, never a fresh
    /// genesis one.
    ///
    /// # Errors
    ///
    /// Returns an error when the proof is malformed for this adapter.
    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError>;

    /// [`Self::verify_finality_in`] under the genesis scheme statuses: test
    /// shorthand only.
    ///
    /// # Errors
    ///
    /// Whatever [`Self::verify_finality_in`] refuses with.
    #[cfg(test)]
    fn verify_finality(
        &self,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        self.verify_finality_in(
            &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            domain,
            commitment,
            proof,
        )
    }

    /// The schemes a finalized `proof` of this adapter's kind was checked
    /// under. Empty for an adapter that names none.
    fn observed_schemes(&self, _proof: &FinalityProof) -> Vec<ObservedScheme> {
        Vec::new()
    }

    /// Reports [`Self::observed_schemes`] to `observer` when `status` is
    /// final. A refused or pending proof reports nothing.
    fn observe_finalized(
        &self,
        status: &FinalityStatus,
        proof: &FinalityProof,
        observer: &mut dyn CryptoObserver,
    ) {
        if matches!(status, FinalityStatus::Finalized) {
            for scheme in self.observed_schemes(proof) {
                observer.observe(scheme);
            }
        }
    }

    /// [`Self::verify_finality_in`], reporting what the verification checked.
    ///
    /// # Errors
    ///
    /// Whatever [`Self::verify_finality_in`] refuses with.
    fn verify_finality_observed_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
        observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityStatus, FinalityError> {
        let status = self.verify_finality_in(registry, domain, commitment, proof)?;
        self.observe_finalized(&status, proof, observer);
        Ok(status)
    }
}

/// The schemes a BLS finality certificate rests on: the BLS12-381 aggregate
/// always, and the scheme of the lane A keys when every signer's validator
/// entry binds one. The LDF certificate that carries the lane signatures themselves is
/// checked on the chain's own import path, not here; what this adapter has
/// verified is the set hash, which commits to both keys of each validator.
fn certificate_schemes(
    cert: &FinalityCert,
    snapshot: &ValidatorSetSnapshot,
) -> Vec<ObservedScheme> {
    let mut schemes = vec![ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG)];
    let lanes: Option<std::collections::BTreeSet<SchemeId>> = snapshot
        .validators
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            cert.bitmap
                .get(index / 8)
                .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
        })
        .map(|(_, validator)| {
            crate::consensus::ldf::sig::LaneKey::from_bytes(&validator.lane_key)
                .ok()
                .map(|key| key.scheme_id())
        })
        .collect();
    schemes.extend(lanes.into_iter().flatten().map(ObservedScheme::Scheme));
    schemes
}

/// Count leading zero bits in a 32-byte block hash (big-endian byte order).
/// Used as a minimal `PoW` difficulty check for declared domain heads.
#[must_use]
pub fn leading_zero_bits(hash: &crate::domain::Hash32) -> u32 {
    let mut bits = 0u32;
    for b in hash {
        if *b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Bounded, deterministic `PoW` light client used by bridge-enabled `PoW` domains.
#[derive(Debug, Clone, Default)]
pub struct PoWHeaderChainFinalityAdapter;

impl DomainFinalityAdapter for PoWHeaderChainFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        crate::domain::types::POW_HEADER_CHAIN_ADAPTER
    }

    fn verify_finality_in(
        &self,
        _registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        let FinalityProof::PoWHeaderChain { headers } = proof else {
            return Err(FinalityError(
                "Expected PoWHeaderChain finality proof".into(),
            ));
        };
        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }
        let params = domain
            .pow_parameters
            .as_ref()
            .ok_or_else(|| FinalityError("PoW header-chain domain has no pow_parameters".into()))?;
        params
            .validate(domain.min_confirmations)
            .map_err(FinalityError)?;

        if headers.is_empty() {
            return Ok(FinalityStatus::Rejected("PoW header chain is empty".into()));
        }
        if headers.len() > params.max_headers as usize {
            return Ok(FinalityStatus::Rejected(format!(
                "PoW header chain has {} headers, maximum is {}",
                headers.len(),
                params.max_headers
            )));
        }

        let target = &headers[0];
        if target.height != commitment.domain_height
            || target.parent_hash != commitment.parent_domain_block_hash
            || target.state_root != commitment.state_root
            || target.tx_root != commitment.tx_root
            || target.event_root != commitment.event_root
            || target.timestamp_ms != commitment.timestamp_ms
        {
            return Ok(FinalityStatus::Rejected(
                "PoW target header does not bind the commitment height, parent, roots, or timestamp".into(),
            ));
        }

        let mut previous_hash = [0u8; 32];
        let mut previous_height = 0u64;
        let mut previous_timestamp = 0u128;
        let mut cumulative_work = 0u128;

        for (index, header) in headers.iter().enumerate() {
            if header.difficulty_bits < params.min_difficulty_bits
                || header.difficulty_bits > params.max_difficulty_bits
            {
                return Ok(FinalityStatus::Rejected(format!(
                    "PoW header {} difficulty {} is outside registered range {}..={}",
                    header.height,
                    header.difficulty_bits,
                    params.min_difficulty_bits,
                    params.max_difficulty_bits
                )));
            }

            if index > 0 {
                if header.height != previous_height.saturating_add(1) {
                    return Ok(FinalityStatus::Rejected(
                        "PoW header heights are not contiguous".into(),
                    ));
                }
                if header.parent_hash != previous_hash {
                    return Ok(FinalityStatus::Rejected(
                        "PoW header parent link mismatch".into(),
                    ));
                }
                if header.timestamp_ms < previous_timestamp {
                    return Ok(FinalityStatus::Rejected(
                        "PoW header timestamps move backwards".into(),
                    ));
                }
            }

            let hash = hash_pow_header(domain, header)?;
            let observed_bits = leading_zero_bits(&hash);
            if observed_bits < header.difficulty_bits {
                return Ok(FinalityStatus::Rejected(format!(
                    "PoW header {} has {} leading zero bits, claims {}",
                    header.height, observed_bits, header.difficulty_bits
                )));
            }
            if index == 0 && hash != commitment.domain_block_hash {
                return Ok(FinalityStatus::Rejected(
                    "PoW target header hash does not match commitment block hash".into(),
                ));
            }

            let header_work = 1u128.checked_shl(header.difficulty_bits).ok_or_else(|| {
                FinalityError("PoW difficulty cannot be represented as u128 work".into())
            })?;
            cumulative_work = cumulative_work.saturating_add(header_work);
            previous_hash = hash;
            previous_height = header.height;
            previous_timestamp = header.timestamp_ms;
        }

        let observed_depth = headers.len() as u64;
        if observed_depth < domain.min_confirmations {
            return Ok(FinalityStatus::Pending {
                required_depth: domain.min_confirmations,
                observed_depth,
            });
        }
        if cumulative_work < params.min_cumulative_work {
            return Ok(FinalityStatus::Rejected(format!(
                "PoW header chain cumulative work {} is below registered minimum {}",
                cumulative_work, params.min_cumulative_work
            )));
        }

        Ok(FinalityStatus::Finalized)
    }
}

/// Bitcoin's median-time-past window: the 11 blocks before a header.
const BITCOIN_MTP_WINDOW: usize = 11;

/// Lower bound on the median of the 11 blocks before the next header, from the
/// trailing timestamps a window knows. Each of the `11 - k` unknown
/// predecessors can pull the median down by at most one rank, so the median is
/// at least the `(k - 5)`-th smallest known value; below six known values
/// nothing can be inferred.
fn bitcoin_median_time_past_floor(known_timestamps: &[u32]) -> Option<u32> {
    let start = known_timestamps.len().saturating_sub(BITCOIN_MTP_WINDOW);
    let window = known_timestamps.get(start..)?;
    let rank = window.len().checked_sub(BITCOIN_MTP_WINDOW / 2 + 1)?;
    let mut sorted = window.to_vec();
    sorted.sort_unstable();
    sorted.get(rank).copied()
}

/// Bounded Bitcoin SPV light client for `bitcoin-spv-v1` domains.
///
/// The trust model mirrors [`PoWHeaderChainFinalityAdapter`]: a window of
/// headers whose first member binds the commitment (height, parent, merkle
/// root, timestamp, block hash), whose successors link back through their
/// `prev_hash`, and whose cumulative chainwork clears the floor the domain
/// registered. What differs is Bitcoin's own consensus data: `SHA256d` of the
/// 80-byte wire image, compact `bits` targets compared the way Bitcoin
/// compares them, and chainwork accumulated as `floor(2^(280-8*size)/mantissa)`
/// rather than a leading-zero proxy. Everything fails closed: a malformed
/// compact target, a window outside the registered bounds, a commitment that
/// a Bitcoin header cannot speak for (a state or event root), or a chain
/// below the work floor is refused, not ignored.
#[derive(Debug, Clone, Default)]
pub struct BitcoinSpvFinalityAdapter;

impl DomainFinalityAdapter for BitcoinSpvFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        crate::domain::types::BITCOIN_SPV_ADAPTER
    }

    fn verify_finality_in(
        &self,
        _registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        let FinalityProof::BitcoinSpv { headers } = proof else {
            return Err(FinalityError("Expected BitcoinSpv finality proof".into()));
        };
        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }
        if commitment.state_root != [0u8; 32] || commitment.event_root != [0u8; 32] {
            return Ok(FinalityStatus::Rejected(
                "A Bitcoin SPV header binds no state root or event root; the commitment claims one"
                    .into(),
            ));
        }
        let params = domain
            .pow_parameters
            .as_ref()
            .ok_or_else(|| FinalityError("Bitcoin SPV domain has no pow_parameters".into()))?;
        params
            .validate(domain.min_confirmations)
            .map_err(FinalityError)?;

        if headers.is_empty() {
            return Ok(FinalityStatus::Rejected(
                "Bitcoin header window is empty".into(),
            ));
        }
        if headers.len() > params.max_headers as usize {
            return Ok(FinalityStatus::Rejected(format!(
                "Bitcoin header window has {} headers, maximum is {}",
                headers.len(),
                params.max_headers
            )));
        }

        let target_header = &headers[0];
        if target_header.height != commitment.domain_height
            || target_header.prev_hash != commitment.parent_domain_block_hash
            || target_header.merkle_root != commitment.tx_root
            || u128::from(target_header.timestamp) * 1000 != commitment.timestamp_ms
        {
            return Ok(FinalityStatus::Rejected(
                "Bitcoin target header does not bind the commitment height, parent, merkle root, or timestamp"
                    .into(),
            ));
        }

        let mut previous_hash: Option<Hash32> = None;
        let mut previous_height = 0u64;
        let mut seen_timestamps: Vec<u32> = Vec::with_capacity(headers.len());
        let mut cumulative_work = 0u128;

        for (index, header) in headers.iter().enumerate() {
            let Some((target, work)) = decode_compact_bits(header.bits) else {
                return Ok(FinalityStatus::Rejected(format!(
                    "Bitcoin header {} carries malformed compact bits {:#010x}",
                    header.height, header.bits
                )));
            };
            let required_leading = target_leading_zero_bits(&target);
            if !(params.min_difficulty_bits..=params.max_difficulty_bits)
                .contains(&required_leading)
            {
                return Ok(FinalityStatus::Rejected(format!(
                    "Bitcoin header {} difficulty {} is outside registered range {}..={}",
                    header.height,
                    required_leading,
                    params.min_difficulty_bits,
                    params.max_difficulty_bits
                )));
            }

            if let Some(parent_hash) = previous_hash {
                if header.height != previous_height.saturating_add(1) {
                    return Ok(FinalityStatus::Rejected(
                        "Bitcoin header heights are not contiguous".into(),
                    ));
                }
                if header.prev_hash != parent_hash {
                    return Ok(FinalityStatus::Rejected(
                        "Bitcoin header parent link mismatch".into(),
                    ));
                }
                // Bitcoin lets a header carry a smaller timestamp than its
                // parent; only the median bound is a consensus rule.
                if bitcoin_median_time_past_floor(&seen_timestamps)
                    .is_some_and(|floor| header.timestamp <= floor)
                {
                    return Ok(FinalityStatus::Rejected(
                        "Bitcoin header timestamp does not exceed the median-time-past floor"
                            .into(),
                    ));
                }
            }

            let mut hash = header.block_hash();
            // Bitcoin compares the digest little-endian as an integer; the
            // reversed bytes compare big-endian, which is a byte-wise compare.
            hash.reverse();
            if hash.as_slice() > target.as_slice() {
                return Ok(FinalityStatus::Rejected(format!(
                    "Bitcoin header {} does not meet its compact target",
                    header.height
                )));
            }
            if index == 0 && header.block_hash() != commitment.domain_block_hash {
                return Ok(FinalityStatus::Rejected(
                    "Bitcoin target header hash does not match commitment block hash".into(),
                ));
            }

            cumulative_work = cumulative_work.saturating_add(work);
            // Wire order, which is what the next header's `prev_hash` carries.
            previous_hash = Some(header.block_hash());
            previous_height = header.height;
            seen_timestamps.push(header.timestamp);
        }

        let observed_depth = headers.len() as u64;
        if observed_depth < domain.min_confirmations {
            return Ok(FinalityStatus::Pending {
                required_depth: domain.min_confirmations,
                observed_depth,
            });
        }
        if cumulative_work < params.min_cumulative_work {
            return Ok(FinalityStatus::Rejected(format!(
                "Bitcoin chainwork {} is below registered minimum {}",
                cumulative_work, params.min_cumulative_work
            )));
        }

        Ok(FinalityStatus::Finalized)
    }
}

#[derive(Debug, Clone, Default)]
pub struct PoSFinalityAdapter;

impl DomainFinalityAdapter for PoSFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "pos-qc-finality"
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::PoS {
                cert,
                validator_snapshot,
            }
            | FinalityProof::PoSPq {
                cert,
                validator_snapshot,
                ..
            } => certificate_schemes(cert, validator_snapshot),
            _ => Vec::new(),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        match proof {
            FinalityProof::PoS {
                cert,
                validator_snapshot,
            } => {
                if let Some(rejected) =
                    reject_retired_scheme(registry, SchemeId::BLS12381_MINSIG, "PoS")
                {
                    return Ok(rejected);
                }
                verify_pos_cert(domain, commitment, cert, validator_snapshot)
            }
            FinalityProof::PoSPq {
                cert,
                validator_snapshot,
                lanes,
            } => {
                let status = verify_pos_cert(domain, commitment, cert, validator_snapshot)?;
                if status != FinalityStatus::Finalized {
                    return Ok(status);
                }
                Ok(
                    match verify_lane_quorum(registry, cert, validator_snapshot, lanes) {
                        Ok(()) => FinalityStatus::Finalized,
                        Err(e) => FinalityStatus::Rejected(format!("PoS lane quorum: {e}")),
                    },
                )
            }
            _ => Err(FinalityError("Expected PoS finality proof".into())),
        }
    }
}

/// The BLS half of a `PoS` proof: binding to the commitment, the registered
/// set and the certificate itself.
fn verify_pos_cert(
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    cert: &FinalityCert,
    validator_snapshot: &ValidatorSetSnapshot,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }

    // Before the certificate is read: a bridge-enabled domain with no
    // registered set has nothing a certificate could be checked against.
    if let Some(rejected) = reject_unregistered_set_for_bridge(domain, "PoS") {
        return Ok(rejected);
    }

    // The certificate signs its own chain id (`FinalityCert::signing_message`)
    // and nothing compared it with the domain being advanced. Two domains that
    // register the same validator set would share one certificate, and a
    // relayer could move this domain's committed tip to a height and hash its
    // own validators never finalized.
    if cert.chain_id != domain.domain_chain_id {
        return Ok(FinalityStatus::Rejected(format!(
            "PoS cert chain id {} does not match domain {} chain id {}",
            cert.chain_id, domain.id, domain.domain_chain_id
        )));
    }

    if cert.checkpoint_height != commitment.domain_height {
        return Ok(FinalityStatus::Rejected(
            "PoS cert height does not match commitment".into(),
        ));
    }

    let commitment_hash = hex::encode(commitment.domain_block_hash);
    if cert.checkpoint_hash != commitment_hash {
        return Ok(FinalityStatus::Rejected(
            "PoS cert hash does not match commitment".into(),
        ));
    }

    // The certificate signs `(chain_id, epoch, height, hash)` and nothing
    // else. Anything beside the hash - the three roots, the nonce writes -
    // is the submitter's, so a commitment that carries nonce writes under
    // this proof is refused: accepting them would write account state a
    // certificate never covered.
    if !commitment.state_updates.is_empty() {
        return Ok(FinalityStatus::Rejected(
            "PoS cert does not attest the commitment's state updates".into(),
        ));
    }

    if validator_snapshot.set_hash != cert.set_hash {
        return Ok(FinalityStatus::Rejected(
            "PoS cert set hash does not match validator snapshot".into(),
        ));
    }
    // A set hash that cannot be decoded is a refusal, not a step to fall
    // Through. These two checks are the only things binding the proof's
    // Validator set to the one the domain registered and the one the
    // Commitment names; `FinalityCertificate::verify` compares the cert's
    // String to the snapshot's and never re-derives either, so a proof
    // Whose set hash parses to nothing would otherwise name its own
    // Validator set. The string arrives inside the proof.
    let decoded_set_hash = hex::decode(&validator_snapshot.set_hash)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| {
            FinalityError(format!(
                "PoS finality proof validator set hash is not 32 bytes of hex: {:?}",
                validator_snapshot.set_hash
            ))
        })?;
    let mut snapshot_set_hash = [0u8; 32];
    snapshot_set_hash.copy_from_slice(&decoded_set_hash);
    if let Err(e) = validator_snapshot.validate_metadata() {
        return Ok(FinalityStatus::Rejected(format!(
            "PoS validator snapshot metadata invalid: {e}"
        )));
    }
    if domain.validator_set_hash != [0u8; 32] && snapshot_set_hash != domain.validator_set_hash {
        return Ok(FinalityStatus::Rejected(
            "PoS validator snapshot does not match registered domain set".into(),
        ));
    }
    if commitment.validator_set_hash != [0u8; 32]
        && commitment.validator_set_hash != snapshot_set_hash
    {
        return Ok(FinalityStatus::Rejected(
            "PoS commitment validator set does not match finality proof".into(),
        ));
    }

    cert.verify(validator_snapshot)
        .map_err(|e| FinalityError(format!("Invalid PoS finality cert: {e}")))?;

    Ok(FinalityStatus::Finalized)
}

#[derive(Debug, Clone)]
pub struct PoAFinalityAdapter {
    /// Count-based quorum numerator (`PoA` is equal-weight, NOT stake-weighted -
    /// `PoA` deliberately has no stake concept, preserving-2 isolation).
    pub quorum_numerator: u64,
    /// Count-based quorum denominator.
    pub quorum_denominator: u64,
}

impl Default for PoAFinalityAdapter {
    fn default() -> Self {
        Self {
            quorum_numerator: 2,
            quorum_denominator: 3,
        }
    }
}

impl PoAFinalityAdapter {
    /// Number of authority signatures required for finality: ceil(N * num / den).
    ///
    /// A zero denominator is a broken configuration, not a quorum of zero: it
    /// used to reach `div_ceil(0)` and panic inside the finality path. It now
    /// fails closed by requiring every authority, and the multiplication
    /// saturates instead of wrapping, so a numerator wide enough to overflow
    /// cannot lower the bar either.
    #[must_use]
    pub(crate) fn required_signatures(&self, authority_count: usize) -> usize {
        if self.quorum_denominator == 0 {
            return authority_count;
        }
        let product = (authority_count as u64).saturating_mul(self.quorum_numerator);
        let required = product.div_ceil(self.quorum_denominator);
        usize::try_from(required).unwrap_or(usize::MAX)
    }

    /// The post-quantum path: the declared keys must hash to the
    /// registered set, every signature must be a authority signature by a
    /// declared authority's key over [`poa_commit_digest`], and distinct
    /// signers must reach the count quorum.
    fn verify_poa_pq(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        authorities: &[PoAAuthorityKey],
        signatures: &[PoAAuthoritySignature],
    ) -> Result<FinalityStatus, FinalityError> {
        self.verify_poa_pq_admitted(registry, domain, commitment, authorities, signatures, None)
    }

    fn verify_poa_pq_admitted(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        authorities: &[PoAAuthorityKey],
        signatures: &[PoAAuthoritySignature],
        admitted: Option<&std::collections::BTreeSet<crate::core::address::Address>>,
    ) -> Result<FinalityStatus, FinalityError> {
        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }
        let keys: std::collections::BTreeMap<crate::core::address::Address, &[u8]> = authorities
            .iter()
            .map(|key| (key.authority, key.public_key.as_slice()))
            .collect();
        if keys.is_empty() || keys.len() != authorities.len() {
            return Ok(FinalityStatus::Rejected(
                "PoA authority set is empty or repeats an authority".into(),
            ));
        }
        if domain.validator_set_hash == [0u8; 32] {
            if let Some(rejected) = reject_unregistered_set_for_bridge(domain, "PoA") {
                return Ok(rejected);
            }
            if let Some(admitted_set) = admitted {
                for authority in keys.keys() {
                    if !admitted_set.contains(authority) {
                        return Ok(FinalityStatus::Rejected(format!(
                            "PoA domain {} commitment authority {authority} is not admitted: \
                             the admission gate revoked it or its KYC horizon elapsed",
                            domain.id
                        )));
                    }
                }
                if keys.len() != admitted_set.len() {
                    return Ok(FinalityStatus::Rejected(format!(
                        "PoA authority set does not match the admitted set for domain {}",
                        domain.id
                    )));
                }
            }
        } else if poa_pq_authority_set_hash(domain, authorities)? != domain.validator_set_hash {
            return Ok(FinalityStatus::Rejected(format!(
                "PoA authority set does not match the set registered for domain {}",
                domain.id
            )));
        }
        let digest = poa_commit_digest(domain.domain_chain_id, domain.id, commitment);
        Ok(
            match self.count_authorities(registry, domain.id, &keys, admitted, &digest, signatures)
            {
                Err(refusal) => FinalityStatus::Rejected(refusal),
                Ok((signed, required)) if signed >= required => FinalityStatus::Finalized,
                Ok((signed, required)) => FinalityStatus::Pending {
                    required_depth: required as u64,
                    observed_depth: signed as u64,
                },
            },
        )
    }

    /// How many authorities of `keys` signed `digest`, and how many the quorum
    /// takes. With `admitted`, only admitted authorities count on either side.
    /// The one count behind a `PoA` block and a change of the domain's set.
    ///
    /// # Errors
    ///
    /// The refusal of the first signature that is not admitted, not from the
    /// set, or does not verify.
    pub(crate) fn count_authorities(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain_id: DomainId,
        keys: &std::collections::BTreeMap<crate::core::address::Address, &[u8]>,
        admitted: Option<&std::collections::BTreeSet<crate::core::address::Address>>,
        digest: &Hash32,
        signatures: &[PoAAuthoritySignature],
    ) -> Result<(usize, usize), String> {
        let active = admitted.map_or(keys.len(), |admitted_set| {
            keys.keys()
                .filter(|authority| admitted_set.contains(authority))
                .count()
        });
        if active == 0 {
            return Err(format!(
                "PoA domain {domain_id} has no admitted authorities in the registered authority set"
            ));
        }
        if let Some(refusal) = padded_signature_list("PoA", signatures, keys.len()) {
            return Err(refusal);
        }
        let mut valid_signers = std::collections::BTreeSet::new();
        for sig in signatures {
            if admitted.is_some_and(|admitted_set| !admitted_set.contains(&sig.authority)) {
                return Err(format!(
                    "PoA domain {domain_id} commitment authority {} is not admitted: \
                     the admission gate revoked it or its KYC horizon elapsed",
                    sig.authority
                ));
            }
            let Some(public_key) = keys.get(&sig.authority) else {
                return Err("PoA signature from a non-authority".into());
            };
            crate::consensus::authority_signature::verify_poa(
                registry,
                sig.authority.as_bytes(),
                public_key,
                digest,
                &sig.signature,
            )
            .map_err(|_| "PoA authority signature verification failed".to_string())?;
            valid_signers.insert(sig.authority);
        }
        Ok((valid_signers.len(), self.required_signatures(active)))
    }

    /// Verify a `PoA` commitment against an optional live `poa_onboarding`
    /// admission set, deriving the active authority set and quorum threshold
    /// from currently admitted (unrevoked, non-expired) members.
    pub(crate) fn verify_finality_admitted_observed_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
        admitted: Option<&std::collections::BTreeSet<crate::core::address::Address>>,
        observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityStatus, FinalityError> {
        let Some(admitted_set) = admitted else {
            return self.verify_finality_observed_in(registry, domain, commitment, proof, observer);
        };
        if admitted_set.is_empty() {
            return Ok(FinalityStatus::Rejected(format!(
                "PoA domain {} has no currently admitted authorities: every authority is not admitted (revoked or KYC horizon elapsed)",
                domain.id
            )));
        }
        match proof {
            FinalityProof::PoA {
                authorities,
                signatures,
            } => {
                for authority in authorities
                    .iter()
                    .chain(signatures.iter().map(|sig| &sig.authority))
                {
                    if !admitted_set.contains(authority) {
                        return Ok(FinalityStatus::Rejected(format!(
                            "PoA domain {} commitment authority {authority} is not admitted: \
                             the admission gate revoked it or its KYC horizon elapsed",
                            domain.id
                        )));
                    }
                }
                let mut live_domain = domain.clone();
                let live_vec: Vec<crate::core::address::Address> =
                    admitted_set.iter().copied().collect();
                live_domain.validator_set_hash = poa_authority_set_hash(domain, &live_vec)?;
                self.verify_finality_observed_in(
                    registry,
                    &live_domain,
                    commitment,
                    proof,
                    observer,
                )
            }
            FinalityProof::PoAPq {
                authorities,
                signatures,
            } => {
                let status = self.verify_poa_pq_admitted(
                    registry,
                    domain,
                    commitment,
                    authorities,
                    signatures,
                    Some(admitted_set),
                )?;
                self.observe_finalized(&status, proof, observer);
                Ok(status)
            }
            _ => self.verify_finality_observed_in(registry, domain, commitment, proof, observer),
        }
    }
}

/// Re-derive the address-only `validator_set_hash` of a `PoA` domain from an
/// authority list carried inside a classical finality proof
/// (`FinalityProof::PoA`), so an adapter can check a proof's claimed
/// authorities against the registered commitment instead of trusting them.
///
/// Only a local chain takes the classical proof; a public network's domain
/// registers [`poa_pq_authority_set_hash`], which covers the keys. A genesis
/// that names authorities without keys registers this value: one
/// `ValidatorEntry` per authority with `stake: 1` (`PoA` is equal-weight and has
/// no stake concept), hashed with `ValidatorSetSnapshot::compute_hash`.
///
/// `compute_hash` sorts by address, so the ordering of `authorities` does not
/// matter, and duplicates must be removed by the caller before hashing,
/// otherwise a proof could pad its list to change the digest.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub(crate) fn poa_authority_set_hash(
    domain: &ConsensusDomain,
    authorities: &[crate::core::address::Address],
) -> Result<Hash32, FinalityError> {
    use crate::chain::finality::ValidatorEntry;

    let entries: Vec<ValidatorEntry> = authorities
        .iter()
        .map(|address| ValidatorEntry {
            address: *address,
            stake: 1,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: Vec::new(),
        })
        .collect();

    Ok(crate::domain::types::validator_set_commitment(
        b"bootstrap_validator_set_hash",
        domain.id,
        &crate::domain::types::RootScheme::Sha3_256,
        ValidatorSetSnapshot::compute_hash(&entries).as_bytes(),
    ))
}

/// A commitment must name the domain whose adapter is judging it.
///
/// `PoS` and BFT certificates bind only a height and a block hash, so without this
/// check a proof made for one domain would finalize the same height and hash on
/// another domain that shares a validator set.
/// Why a proof carries more signatures than its set has members. A repeated
/// signature counts once and is verified every time, so without this ceiling
/// whoever relays an honest proof can fill the rest of a transaction with
/// copies of one signature and have every node verify each.
fn padded_signature_list(
    label: &str,
    signatures: &[PoAAuthoritySignature],
    members: usize,
) -> Option<String> {
    (signatures.len() > members).then(|| {
        format!(
            "{label} proof carries {} signatures for {members} authorities",
            signatures.len()
        )
    })
}

fn reject_commitment_domain_mismatch(
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
) -> Option<FinalityStatus> {
    if domain.id != commitment.domain_id {
        return Some(FinalityStatus::Rejected(format!(
            "Commitment names domain {} but domain {} is being verified",
            commitment.domain_id, domain.id
        )));
    }
    None
}

/// A bridge-enabled domain must have a registered validator set before any
/// set-bound proof can finalize on it.
///
/// Every adapter that binds a proof to `domain.validator_set_hash` skips the
/// binding when the hash is zero, because a domain with no registered set
/// has nothing to compare against. For a domain that only settles its own
/// commitments that is a documented convention. For a domain that mints
/// bridged value it is the whole guarantee: with the binding skipped, the
/// validator snapshot, the stakes and the keys are all the submitter's, the
/// certificate verifies against the set it names for itself, and a forged
/// finality settles a bridge mint. The shipped mainnet bootstrap list has
/// exactly this shape for its `PoS` and BFT domains (bridge on, no set), so
/// until a launch ceremony registers their validator sets those two
/// domains finalize nothing, which is the honest state of a bridge with no
/// one behind it.
fn reject_unregistered_set_for_bridge(
    domain: &ConsensusDomain,
    label: &str,
) -> Option<FinalityStatus> {
    if domain.bridge_enabled && domain.validator_set_hash == [0u8; 32] {
        return Some(FinalityStatus::Rejected(format!(
            "{label} finality refused: bridge-enabled domain {} has no registered validator set",
            domain.id
        )));
    }
    None
}

/// Check a proof's authority set against the one the domain was registered
/// with, returning a rejection reason when they disagree.
///
/// Without this the authority set is whatever the proof says it is: an
/// attacker supplies three keys it controls, signs with two of them, and
/// `ceil(3 * 2 / 3) = 2` is met, so the commitment finalizes. Every
/// stake-weighted adapter here already binds its validator set to
/// `domain.validator_set_hash` (`PoSFinalityAdapter`, `BftFinalityAdapter`,
/// and both certificate branches of `AttestationQuorumFinality`); the
/// two count-weighted `PoA` branches were the ones that did not.
///
/// A domain with a zero `validator_set_hash` has no registered set to compare
/// against, the same convention the stake-weighted adapters use, and is left
/// to the quorum check alone, unless the domain is bridge-enabled: see
/// [`reject_unregistered_set_for_bridge`].
fn reject_unregistered_poa_authorities(
    domain: &ConsensusDomain,
    authority_set: &std::collections::BTreeSet<crate::core::address::Address>,
    label: &str,
) -> Result<Option<FinalityStatus>, FinalityError> {
    if domain.validator_set_hash == [0u8; 32] {
        return Ok(reject_unregistered_set_for_bridge(domain, label));
    }
    let declared: Vec<crate::core::address::Address> = authority_set.iter().copied().collect();
    let derived = poa_authority_set_hash(domain, &declared)?;
    if derived != domain.validator_set_hash {
        return Ok(Some(FinalityStatus::Rejected(format!(
            "{label} authority set does not match the set registered for domain {}",
            domain.id
        ))));
    }
    Ok(None)
}

impl DomainFinalityAdapter for PoAFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "poa-authority-quorum"
    }

    /// The authority signatures this adapter checks: Ed25519, and ML-DSA-87
    /// for the post-quantum `PoA` form.
    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::PoA { .. } => vec![ObservedScheme::Scheme(SchemeId::ED25519)],
            FinalityProof::PoAPq { .. } => vec![
                ObservedScheme::Scheme(SchemeId::ED25519),
                ObservedScheme::Scheme(SchemeId::ML_DSA_87),
            ],
            _ => Vec::new(),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        if let FinalityProof::PoAPq {
            authorities,
            signatures,
        } = proof
        {
            return self.verify_poa_pq(registry, domain, commitment, authorities, signatures);
        }
        if let Some(rejected) = reject_retired_scheme(registry, SchemeId::ED25519, "PoA") {
            return Ok(rejected);
        }
        // PoA finality now verifies REAL ed25519 signatures from the
        // Approved authority set (count-based quorum), instead of trusting a
        // Self-reported signer_count. `domain` and `commitment` are genuinely
        // Used. This does NOT touch the permissionless stake registry, PoA
        // Keeps its own separate, stake-free authority/signature model
        // (isolation preserved).
        let FinalityProof::PoA {
            authorities,
            signatures,
        } = proof
        else {
            return Err(FinalityError("Expected PoA finality proof".into()));
        };

        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }

        if authorities.is_empty() {
            return Ok(FinalityStatus::Rejected(
                "PoA authority set is empty".into(),
            ));
        }

        // De-duplicate the declared authority set (order-independent).
        let authority_set: std::collections::BTreeSet<crate::core::address::Address> =
            authorities.iter().copied().collect();

        // The authority set arrives inside the proof, and the quorum is a
        // fraction of its size, so an unbound set lets a proof choose its own
        // denominator. Bind it to the set the domain registered.
        if let Some(rejected) = reject_unregistered_poa_authorities(domain, &authority_set, "PoA")?
        {
            return Ok(rejected);
        }

        if let Some(refusal) = padded_signature_list("PoA", signatures, authority_set.len()) {
            return Ok(FinalityStatus::Rejected(refusal));
        }

        // The message every authority must have signed, bound to THIS commitment.
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, commitment);

        // Count DISTINCT authorities with a valid signature over `msg`.
        let mut valid_signers: std::collections::BTreeSet<crate::core::address::Address> =
            std::collections::BTreeSet::new();
        for sig in signatures {
            // The signer must be a member of the declared authority set.
            if !authority_set.contains(&sig.authority) {
                return Ok(FinalityStatus::Rejected(
                    "PoA signature from a non-authority".into(),
                ));
            }
            // Verify the real ed25519 signature (authority address == pubkey).
            if crate::crypto::primitives::verify_signature(
                &msg,
                &sig.signature,
                sig.authority.as_bytes(),
            )
            .is_err()
            {
                return Ok(FinalityStatus::Rejected(
                    "PoA signature verification failed".into(),
                ));
            }
            valid_signers.insert(sig.authority);
        }

        let required = self.required_signatures(authority_set.len());
        if valid_signers.len() >= required {
            Ok(FinalityStatus::Finalized)
        } else {
            Ok(FinalityStatus::Pending {
                required_depth: required as u64,
                observed_depth: valid_signers.len() as u64,
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct BftFinalityAdapter {
    /// Retained for API/config compatibility. NOTE: the effective quorum
    /// Is now enforced cryptographically inside `FinalityCert::verify` via
    /// `ValidatorSetSnapshot::quorum_stake` (stake-weighted, using the global
    /// `FINALITY_QUORUM_*` constants), not by these fields.
    pub quorum_numerator: u64,
    pub quorum_denominator: u64,
}

impl Default for BftFinalityAdapter {
    fn default() -> Self {
        Self {
            quorum_numerator: 2,
            quorum_denominator: 3,
        }
    }
}

impl DomainFinalityAdapter for BftFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "bft-quorum-commit"
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::Bft {
                cert,
                validator_snapshot,
                ..
            }
            | FinalityProof::BftPq {
                cert,
                validator_snapshot,
                ..
            } => certificate_schemes(cert, validator_snapshot),
            _ => Vec::new(),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        match proof {
            FinalityProof::Bft {
                round: _,
                commit_hash,
                cert,
                validator_snapshot,
            } => {
                if let Some(rejected) =
                    reject_retired_scheme(registry, SchemeId::BLS12381_MINSIG, "BFT")
                {
                    return Ok(rejected);
                }
                verify_bft_cert(domain, commitment, commit_hash, cert, validator_snapshot)
            }
            FinalityProof::BftPq {
                round: _,
                commit_hash,
                cert,
                validator_snapshot,
                lanes,
            } => {
                let status =
                    verify_bft_cert(domain, commitment, commit_hash, cert, validator_snapshot)?;
                if status != FinalityStatus::Finalized {
                    return Ok(status);
                }
                Ok(
                    match verify_lane_quorum(registry, cert, validator_snapshot, lanes) {
                        Ok(()) => FinalityStatus::Finalized,
                        Err(e) => FinalityStatus::Rejected(format!("BFT lane quorum: {e}")),
                    },
                )
            }
            _ => Err(FinalityError("Expected BFT finality proof".into())),
        }
    }
}

/// The BLS half of a BFT proof. BFT verifies a real commit certificate (BLS
/// aggregate over the validator set) with the same primitive as `PoS`
/// (`FinalityCert::verify`), instead of trusting a self-reported
/// `signer_count`.
fn verify_bft_cert(
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    commit_hash: &Hash32,
    cert: &FinalityCert,
    validator_snapshot: &ValidatorSetSnapshot,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }

    // Before the certificate is read: a bridge-enabled domain with no
    // registered set has nothing a certificate could be checked against.
    if let Some(rejected) = reject_unregistered_set_for_bridge(domain, "BFT") {
        return Ok(rejected);
    }

    if validator_snapshot.validators.is_empty() {
        return Ok(FinalityStatus::Rejected(
            "BFT validator set is empty".into(),
        ));
    }

    // Bind the commit hash to THIS commitment's block hash.
    if *commit_hash != commitment.domain_block_hash {
        return Ok(FinalityStatus::Rejected(
            "BFT commit hash does not match commitment block hash".into(),
        ));
    }

    // Same binding as the PoS arm: the certificate commits to its chain id
    // and that value was never compared with the domain's, so a certificate
    // from another chain with the same validator set verified here.
    if cert.chain_id != domain.domain_chain_id {
        return Ok(FinalityStatus::Rejected(format!(
            "BFT cert chain id {} does not match domain {} chain id {}",
            cert.chain_id, domain.id, domain.domain_chain_id
        )));
    }

    // Bind the certificate to THIS commitment (height + hash).
    if cert.checkpoint_height != commitment.domain_height {
        return Ok(FinalityStatus::Rejected(
            "BFT cert height does not match commitment".into(),
        ));
    }
    let commitment_hash = hex::encode(commitment.domain_block_hash);
    if cert.checkpoint_hash != commitment_hash {
        return Ok(FinalityStatus::Rejected(
            "BFT cert hash does not match commitment".into(),
        ));
    }

    // The certificate signs `(chain_id, epoch, height, hash)`; the nonce
    // writes are not in it. Same seam as the PoS adapter above.
    if !commitment.state_updates.is_empty() {
        return Ok(FinalityStatus::Rejected(
            "BFT cert does not attest the commitment's state updates".into(),
        ));
    }

    // Bind cert/snapshot together and to the registered domain set.
    if validator_snapshot.set_hash != cert.set_hash {
        return Ok(FinalityStatus::Rejected(
            "BFT cert set hash does not match validator snapshot".into(),
        ));
    } // A set hash that cannot be decoded is a refusal, not a step to fall
      // through. These two comparisons are the only things binding the
      // proof's validator set to the one the domain registered and the one
      // the commitment names; `FinalityCert::verify` compares the cert's
      // string to the snapshot's and never re-derives either, so a proof
      // whose set hash parses to nothing would otherwise name its own
      // validator set and sign with it. The PoS adapter and both branches
      // of the attestation quorum adapter already refuse here; this was
      // the one remaining fall-through.
    let decoded_set_hash = hex::decode(&validator_snapshot.set_hash)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| {
            FinalityError(format!(
                "BFT finality proof validator set hash is not 32 bytes of hex: {:?}",
                validator_snapshot.set_hash
            ))
        })?;
    let mut snapshot_set_hash = [0u8; 32];
    snapshot_set_hash.copy_from_slice(&decoded_set_hash);
    if let Err(e) = validator_snapshot.validate_metadata() {
        return Ok(FinalityStatus::Rejected(format!(
            "BFT validator snapshot metadata invalid: {e}"
        )));
    }
    if domain.validator_set_hash != [0u8; 32] && snapshot_set_hash != domain.validator_set_hash {
        return Ok(FinalityStatus::Rejected(
            "BFT validator snapshot does not match registered domain set".into(),
        ));
    }
    if commitment.validator_set_hash != [0u8; 32]
        && commitment.validator_set_hash != snapshot_set_hash
    {
        return Ok(FinalityStatus::Rejected(
            "BFT commitment validator set does not match finality proof".into(),
        ));
    }

    // Cryptographic quorum + aggregate-signature verification.
    cert.verify(validator_snapshot)
        .map_err(|e| FinalityError(format!("Invalid BFT finality cert: {e}")))?;

    Ok(FinalityStatus::Finalized)
}

#[derive(Debug, Clone, Default)]
pub struct ZkFinalityAdapter;

impl ZkFinalityAdapter {
    /// Verify ZK finality against an already-accepted proof claim (
    /// Option B).
    ///
    /// The raw STARK proof is NOT re-verified here, it was already
    /// Cryptographically verified when it was submitted via `submit_zk_proof`
    /// And recorded in the `ProofClaimRegistry`. This method enforces the
    /// Binding the audit found missing:
    ///
    /// - `accepted_claim_root` is the `final_state_root` of the claim the
    ///   Registry accepted for `(domain_id, target_height)` - `None` if no such
    ///   Claim exists.
    /// - It must match BOTH the proof's declared `final_state_root` AND the
    ///   `commitment.state_root`, so a finality request cannot borrow a proof
    ///   Accepted for a different state.
    ///
    /// `domain` and `commitment` are now genuinely USED (the audit flagged their
    /// Former underscore-ignored state).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn verify_finality_with_claim(
        &self,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
        accepted_claim_root: Option<Hash32>,
    ) -> Result<FinalityStatus, FinalityError> {
        let FinalityProof::Zk {
            domain_id,
            target_height,
            final_state_root,
        } = proof
        else {
            return Err(FinalityError("Expected ZK finality proof".into()));
        };

        // The proof reference must be for THIS domain and THIS commitment height.
        if *domain_id != domain.id {
            return Ok(FinalityStatus::Rejected(format!(
                "ZK proof domain {} does not match commitment domain {}",
                domain_id, domain.id
            )));
        }
        if *target_height != commitment.domain_height {
            return Ok(FinalityStatus::Rejected(format!(
                "ZK proof height {} does not match commitment height {}",
                target_height, commitment.domain_height
            )));
        }

        // There must be an accepted, cryptographically-verified claim.
        let claim_root = match accepted_claim_root {
            Some(root) => root,
            None => {
                return Ok(FinalityStatus::Rejected(
                    "no accepted ZK proof for this (domain, height) claim".into(),
                ));
            }
        };

        // Bind the proof to the accepted claim...
        if claim_root != *final_state_root {
            return Ok(FinalityStatus::Rejected(
                "ZK proof final_state_root does not match accepted claim".into(),
            ));
        }
        // ...and bind the claim to THIS commitment (the missing link the audit
        // Called out).
        if commitment.state_root != *final_state_root {
            return Ok(FinalityStatus::Rejected(
                "ZK proof/commitment state root mismatch".into(),
            ));
        }

        Ok(FinalityStatus::Finalized)
    }
}

impl DomainFinalityAdapter for ZkFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "zk-proof-verification"
    }

    /// The claim the proof refers to was verified as a `BudZero` STARK, which
    /// rests on a hash function only.
    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::Zk { .. } => vec![ObservedScheme::Proof(AssumptionClass::Hash)],
            _ => Vec::new(),
        }
    }

    /// The generic trait entry point cannot reach the `ProofClaimRegistry`, so
    /// It must NEVER finalise on its own. ZK finality is resolved exclusively
    /// Through `Blockchain::verify_domain_commitment_finality`, which calls
    /// [`ZkFinalityAdapter::verify_finality_with_claim`] with the registry
    /// Lookup. This fail-closed default prevents a second, registry-less
    /// Verification path from re-emerging.
    fn verify_finality_in(
        &self,
        _registry: &crate::crypto::scheme::SchemeStatusRegistry,
        _domain: &ConsensusDomain,
        _commitment: &DomainCommitment,
        _proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        Ok(FinalityStatus::Rejected(
            "ZK finality must be resolved via the ProofClaimRegistry (verify_finality_with_claim)"
                .into(),
        ))
    }
}

/// The attester-quorum check shared by attestation domains: a registered
/// authority set (`PoA`, Ed25519 retired by the registry) or a registered
/// stake set (`PoS` or BFT certificate) signed this commitment.
#[derive(Debug, Clone, Default)]
struct AttestationQuorumFinality;

impl DomainFinalityAdapter for AttestationQuorumFinality {
    fn adapter_name(&self) -> &'static str {
        crate::domain::types::AI_INFERENCE_ADAPTER
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::PoA { .. } | FinalityProof::PoAPq { .. } => {
                PoAFinalityAdapter::default().observed_schemes(proof)
            }
            FinalityProof::PoS { .. } | FinalityProof::PoSPq { .. } => {
                PoSFinalityAdapter.observed_schemes(proof)
            }
            FinalityProof::Bft { .. } | FinalityProof::BftPq { .. } => {
                BftFinalityAdapter::default().observed_schemes(proof)
            }
            _ => Vec::new(),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        if domain.id != commitment.domain_id {
            return Ok(FinalityStatus::Rejected("Domain ID mismatch".into()));
        }
        match proof {
            FinalityProof::PoAPq { .. } => PoAFinalityAdapter::default()
                .verify_finality_in(registry, domain, commitment, proof),
            FinalityProof::PoA {
                authorities,
                signatures,
            } => {
                if let Some(rejected) =
                    reject_retired_scheme(registry, SchemeId::ED25519, "Attestation quorum")
                {
                    return Ok(rejected);
                }
                if authorities.is_empty() || signatures.is_empty() {
                    return Ok(FinalityStatus::Rejected(
                        "Empty attestation quorum signatures".into(),
                    ));
                }
                let authority_set: std::collections::BTreeSet<crate::core::address::Address> =
                    authorities.iter().copied().collect();
                // Same binding as the plain PoA adapter: the attesting set has
                // to be the one the domain registered, not the one the proof
                // nominates for itself.
                if let Some(rejected) = reject_unregistered_poa_authorities(
                    domain,
                    &authority_set,
                    "Attestation quorum",
                )? {
                    return Ok(rejected);
                }
                let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, commitment);
                if let Some(refusal) =
                    padded_signature_list("Attestation quorum", signatures, authority_set.len())
                {
                    return Ok(FinalityStatus::Rejected(refusal));
                }
                let mut valid_signers = std::collections::BTreeSet::new();
                for sig in signatures {
                    if !authority_set.contains(&sig.authority) {
                        return Ok(FinalityStatus::Rejected(
                            "Attestation quorum signature from unlisted authority".into(),
                        ));
                    }
                    if crate::crypto::primitives::verify_signature(
                        &msg,
                        &sig.signature,
                        sig.authority.as_bytes(),
                    )
                    .is_err()
                    {
                        return Ok(FinalityStatus::Rejected(
                            "Attestation quorum signature verification failed".into(),
                        ));
                    }
                    valid_signers.insert(sig.authority);
                }
                let required = (authority_set.len() * 2).div_ceil(3);
                if valid_signers.len() >= required {
                    Ok(FinalityStatus::Finalized)
                } else {
                    Ok(FinalityStatus::Pending {
                        required_depth: required as u64,
                        observed_depth: valid_signers.len() as u64,
                    })
                }
            }
            FinalityProof::PoS {
                cert,
                validator_snapshot,
            } => {
                if let Some(rejected) =
                    reject_retired_scheme(registry, SchemeId::BLS12381_MINSIG, "Attestation quorum")
                {
                    return Ok(rejected);
                }
                // Real PoS verification - same checks as
                // PosFinalityAdapter (lines 470-525). Previously this branch only
                // Checked agg_sig_bls.is_empty and height/hash match, which
                // Allowed a fake agg_sig_bls to pass if height/hash matched.
                if let Some(rejected) =
                    reject_unregistered_set_for_bridge(domain, "Attestation quorum PoS")
                {
                    return Ok(rejected);
                }
                if validator_snapshot.validators.is_empty() {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum PoS validator set is empty".into(),
                    ));
                }
                if cert.chain_id != domain.domain_chain_id {
                    return Ok(FinalityStatus::Rejected(format!(
                        "Attestation quorum PoS cert chain id {} does not match domain {} chain id {}",
                        cert.chain_id, domain.id, domain.domain_chain_id
                    )));
                }
                if cert.checkpoint_height != commitment.domain_height {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum PoS cert height mismatch".into(),
                    ));
                }
                let commitment_hash = hex::encode(commitment.domain_block_hash);
                if cert.checkpoint_hash != commitment_hash {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum PoS cert hash mismatch".into(),
                    ));
                }
                if validator_snapshot.set_hash != cert.set_hash {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum PoS cert set hash does not match validator snapshot"
                            .into(),
                    ));
                } // A set hash that cannot be decoded is a refusal, not a step
                  // To fall through: these two checks are the only things binding
                  // The proof's validator set to the registered one, and the
                  // String arrives inside the proof.
                let decoded_set_hash = hex::decode(&validator_snapshot.set_hash)
                    .ok()
                    .filter(|bytes| bytes.len() == 32)
                    .ok_or_else(|| {
                        FinalityError(format!(
                            "attestation quorum PoS finality proof validator set hash is not 32 bytes of hex: {:?}",
                            validator_snapshot.set_hash
                        ))
                    })?;
                let mut snapshot_set_hash = [0u8; 32];
                snapshot_set_hash.copy_from_slice(&decoded_set_hash);
                if let Err(e) = validator_snapshot.validate_metadata() {
                    return Ok(FinalityStatus::Rejected(format!(
                        "Attestation quorum PoS validator snapshot metadata invalid: {e}"
                    )));
                }
                if domain.validator_set_hash != [0u8; 32]
                    && snapshot_set_hash != domain.validator_set_hash
                {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum PoS validator snapshot does not match registered domain set".into(),
                    ));
                }
                if commitment.validator_set_hash != [0u8; 32]
                    && commitment.validator_set_hash != snapshot_set_hash
                {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum PoS commitment validator set does not match finality proof".into(),
                    ));
                }
                cert.verify(validator_snapshot).map_err(|e| {
                    FinalityError(format!("Invalid attestation quorum PoS finality cert: {e}"))
                })?;
                Ok(FinalityStatus::Finalized)
            }
            FinalityProof::Bft {
                round: _,
                commit_hash,
                cert,
                validator_snapshot,
            } => {
                if let Some(rejected) = reject_retired_scheme(
                    registry,
                    SchemeId::BLS12381_MINSIG,
                    "Attestation quorum BFT",
                ) {
                    return Ok(rejected);
                }
                // Real BFT verification - same checks as
                // BftFinalityAdapter (lines 665-730). Previously this branch only
                // Checked agg_sig_bls.is_empty and height/hash match.
                if let Some(rejected) =
                    reject_unregistered_set_for_bridge(domain, "Attestation quorum BFT")
                {
                    return Ok(rejected);
                }
                if validator_snapshot.validators.is_empty() {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT validator set is empty".into(),
                    ));
                }
                if *commit_hash != commitment.domain_block_hash {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT commit hash does not match commitment".into(),
                    ));
                }
                if cert.chain_id != domain.domain_chain_id {
                    return Ok(FinalityStatus::Rejected(format!(
                        "Attestation quorum BFT cert chain id {} does not match domain {} chain id {}",
                        cert.chain_id, domain.id, domain.domain_chain_id
                    )));
                }
                if cert.checkpoint_height != commitment.domain_height {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT cert height mismatch".into(),
                    ));
                }
                let commitment_hash = hex::encode(commitment.domain_block_hash);
                if cert.checkpoint_hash != commitment_hash {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT cert hash mismatch".into(),
                    ));
                }
                if validator_snapshot.set_hash != cert.set_hash {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT cert set hash does not match validator snapshot"
                            .into(),
                    ));
                } // A set hash that cannot be decoded is a refusal, not a step
                  // To fall through: these two checks are the only things binding
                  // The proof's validator set to the registered one, and the
                  // String arrives inside the proof.
                let decoded_set_hash = hex::decode(&validator_snapshot.set_hash)
                    .ok()
                    .filter(|bytes| bytes.len() == 32)
                    .ok_or_else(|| {
                        FinalityError(format!(
                            "attestation quorum BFT finality proof validator set hash is not 32 bytes of hex: {:?}",
                            validator_snapshot.set_hash
                        ))
                    })?;
                let mut snapshot_set_hash = [0u8; 32];
                snapshot_set_hash.copy_from_slice(&decoded_set_hash);
                if let Err(e) = validator_snapshot.validate_metadata() {
                    return Ok(FinalityStatus::Rejected(format!(
                        "Attestation quorum BFT validator snapshot metadata invalid: {e}"
                    )));
                }
                if domain.validator_set_hash != [0u8; 32]
                    && snapshot_set_hash != domain.validator_set_hash
                {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT validator snapshot does not match registered domain set".into(),
                    ));
                }
                if commitment.validator_set_hash != [0u8; 32]
                    && commitment.validator_set_hash != snapshot_set_hash
                {
                    return Ok(FinalityStatus::Rejected(
                        "Attestation quorum BFT commitment validator set does not match finality proof".into(),
                    ));
                }
                cert.verify(validator_snapshot).map_err(|e| {
                    FinalityError(format!("Invalid attestation quorum BFT finality cert: {e}"))
                })?;
                Ok(FinalityStatus::Finalized)
            }
            _ => Ok(FinalityStatus::Rejected(
                "Unsupported or unverified attestation quorum proof format".into(),
            )),
        }
    }
}

/// Finality for the AI inference attestation domain.
///
/// AI verifiers stake and attest to inference results; agreement at the
/// domain's threshold produces an `AiInferenceOutcome` that reaches the
/// settlement layer through `GlobalBlockHeader::ai_root`. At this layer the
/// question is the same one every other attestation domain answers: did
/// enough registered attesters sign *this* commitment.
///
/// This exists as its own type rather than reusing a shared attestation
/// adapter because of the name. Registration
/// requires `finality_adapter == "ai-inference-threshold"`
/// (`blockchain.rs`), and the runtime path re-checks the selected adapter's
/// `adapter_name()` against that same field. Pointing the `AiInference` arm at
/// the storage adapter meant comparing `"ai-inference-threshold"` against
/// `"storage-attestation-v1"`, which never matches, so an `AiInference`
/// domain could be registered but not one of its commitments could ever
/// finalize. Measured across all seven kinds, it was the only disagreeing
/// pair:
///
/// ```text
/// PoW                record=pow-header-chain-v1    runtime=pow-header-chain-v1    OK
/// PoS                record=pos-qc-finality        runtime=pos-qc-finality        OK
/// PoA                record=poa-authority-quorum   runtime=poa-authority-quorum   OK
/// Bft                record=bft-quorum-commit      runtime=bft-quorum-commit      OK
/// Zk                 record=zk-proof-verification  runtime=zk-proof-verification  OK
/// AiInference        record=ai-inference-threshold runtime=storage-attestation-v1 DISAGREES
/// ```
///
/// The same class of dead wiring was already found and fixed once in the `Zk`
/// arm, which used to call a trait method that always rejected.
#[derive(Debug, Clone, Default)]
pub struct AiInferenceFinalityAdapter;

impl DomainFinalityAdapter for AiInferenceFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        crate::domain::types::AI_INFERENCE_ADAPTER
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        AttestationQuorumFinality.observed_schemes(proof)
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        AttestationQuorumFinality.verify_finality_in(registry, domain, commitment, proof)
    }
}

/// The commitment-side digest of a finality proof.
///
/// # Errors
///
/// When the proof cannot be serialized. The earlier body substituted a
/// constant for the encoding in that case, so every unserializable proof
/// hashed to one value and a commitment carrying that value matched all of
/// them; the comment above it said "fail fast" while the code did the
/// opposite. `bincode` cannot fail on any of the shapes `FinalityProof`
/// holds today, so the `Err` arm is unreachable in practice, but a hash
/// function that returns a value for an input it could not read is not one
/// a commitment should be built on.
pub fn hash_finality_proof(proof: &FinalityProof) -> Result<[u8; 32], FinalityError> {
    let encoded = bincode::serialize(proof)
        .map_err(|e| FinalityError(format!("finality proof cannot be serialized: {e}")))?;
    Ok(crate::core::hash::hash_fields_bytes(&[
        b"BDLM_FINALITY_PROOF_V1",
        &encoded,
    ]))
}

#[must_use]
pub fn empty_event_root() -> [u8; 32] {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_EMPTY_DOMAIN_EVENT_ROOT_V1"])
}

// ---------------------------------------------------------------------------
// DAG-family structural finality.
//
// A quorum certificate (BFT, PoS or PoA) says the domain's validators agreed
// on a block hash. It says nothing about the structure the family claims: a
// DAG's anchor, a PoH ladder's ordering, a PoSpace plot's work. A domain of
// those families finalized by delegation alone would be trusting a signature
// over a claim nobody recomputed.
//
// The three proofs below carry the family's own structure, and this module
// recomputes it from the commitment so the submitter cannot choose the value
// the proof is checked against. The agreement half stays the same two-thirds
// authority quorum the PoA path already uses, over a message that also binds
// the structural root.
//
// Nothing in this module promotes a commitment on the size of a payload.
// ---------------------------------------------------------------------------

/// Leading zero bits a `PoSpace` quality hash must show before the plot may
/// claim a slot. A registered floor rather than a per-domain parameter: the
/// domain's `pow_parameters` describe a header chain, and borrowing them here
/// would let a registrant lower a difficulty this adapter never claimed.
/// Convenience: exposed for external DAG-family domain producers.
pub const DAG_FAMILY_QUALITY_BITS: u32 = 16;

/// The longest `PoH` ladder one commitment may carry. One tick is one hash, so
/// this is also the exact number of hashes a verifier performs: an unbounded
/// ladder is a denial-of-service lever inside a block, not a proof.
/// Convenience: exposed for external `PoH` domain producers.
pub const DAG_FAMILY_MAX_POH_TICKS: usize = 1024;

/// The largest authority set a DAG-family proof may declare.
/// Convenience: exposed for external DAG-family domain producers.
pub const DAG_FAMILY_MAX_AUTHORITIES: usize = 256;

/// The anchor hash a DAG domain commits to.
///
/// The anchor is *derived* rather than carried: a submitter that could name its
/// own anchor could finalize any commitment by pointing at an anchor that never
/// existed, and no signature check would notice, because the signatures would
/// cover the lie. `parent_anchor` is part of the derivation so the anchor
/// commits to the DAG edge it extends, and the committed block hash is part of
/// it so the anchor and the commitment cannot be presented apart.
/// Convenience: exposed for external DAG domain producers constructing proofs.
#[must_use]
pub fn dag_anchor_hash(
    chain_id: u64,
    domain_id: DomainId,
    round: u64,
    parent_anchor: Hash32,
    block_hash: Hash32,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_DAG_ANCHOR_V1",
        &chain_id.to_le_bytes(),
        &domain_id.to_le_bytes(),
        &round.to_le_bytes(),
        &parent_anchor,
        &block_hash,
    ])
}

/// The digest a DAG authority signs: the anchor-bearing header followed by the
/// full commitment binding message, so every field a `PoA` authority covers is
/// covered here as well.
#[must_use]
pub(crate) fn dag_commit_signing_message(
    chain_id: u64,
    domain_id: DomainId,
    round: u64,
    anchor: Hash32,
    parent_anchor: Hash32,
    commitment: &DomainCommitment,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(19 + 8 + 8 + 8 + 32 + 32 + 256);
    msg.extend_from_slice(b"BDLM_DAG_COMMIT_V1");
    msg.extend_from_slice(&chain_id.to_le_bytes());
    msg.extend_from_slice(&domain_id.to_le_bytes());
    msg.extend_from_slice(&round.to_le_bytes());
    msg.extend_from_slice(&anchor);
    msg.extend_from_slice(&parent_anchor);
    msg.extend_from_slice(&poa_commit_signing_message(chain_id, domain_id, commitment));
    msg
}

/// The root of a `PoH` ladder, bound to the commitment it orders.
/// Convenience: exposed for external `PoH` domain producers constructing proofs.
#[must_use]
pub fn poh_ladder_root(
    chain_id: u64,
    domain_id: DomainId,
    block_hash: Hash32,
    last_tick: Hash32,
    tick_count: u64,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_POH_ROOT_V1",
        &chain_id.to_le_bytes(),
        &domain_id.to_le_bytes(),
        &block_hash,
        &last_tick,
        &tick_count.to_le_bytes(),
    ])
}

/// One `PoH` tick: the hash a verifier must reproduce to accept the ladder.
/// Convenience: exposed for external `PoH` domain producers constructing proofs.
#[must_use]
pub fn poh_next_tick(previous: &Hash32) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_POH_TICK_V1", previous])
}

/// The digest a `PoH` authority signs: the ladder root plus the commitment.
#[must_use]
pub(crate) fn poh_commit_signing_message(
    chain_id: u64,
    domain_id: DomainId,
    root: Hash32,
    commitment: &DomainCommitment,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(18 + 8 + 8 + 32 + 256);
    msg.extend_from_slice(b"BDLM_POH_COMMIT_V1");
    msg.extend_from_slice(&chain_id.to_le_bytes());
    msg.extend_from_slice(&domain_id.to_le_bytes());
    msg.extend_from_slice(&root);
    msg.extend_from_slice(&poa_commit_signing_message(chain_id, domain_id, commitment));
    msg
}

/// The plot identifier a prover owns.
///
/// Derived from the prover's key and the domain's registered `config_hash`, so
/// a prover cannot present another prover's plot: the identifier would not
/// match the key that has to sign the claim, and a plot built for one farm
/// cannot be replayed at another.
/// Convenience: exposed for external `PoSpace` domain producers constructing proofs.
#[must_use]
pub fn pospace_plot_id(prover: &crate::core::address::Address, config_hash: &Hash32) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_POSPACE_PLOT_V1", prover.as_bytes(), config_hash])
}

/// The challenge a plot answers: a value the prover cannot choose, derived from
/// the commitment being finalized.
/// Convenience: exposed for external `PoSpace` domain producers constructing proofs.
#[must_use]
pub fn pospace_challenge(domain: &ConsensusDomain, commitment: &DomainCommitment) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_POSPACE_CHALLENGE_V1",
        &domain.domain_chain_id.to_le_bytes(),
        &domain.id.to_le_bytes(),
        &commitment.domain_height.to_le_bytes(),
        &commitment.domain_block_hash,
        &commitment.parent_domain_block_hash,
    ])
}

/// The quality a plot reaches for a challenge: the leading zero bits of this
/// hash are the work the space buys, exactly as a `PoW` hash's leading zero bits
/// are the work the computation buys.
/// Convenience: exposed for external `PoSpace` domain producers constructing proofs.
#[must_use]
pub fn pospace_quality(plot_id: &Hash32, challenge: &Hash32) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[b"BDLM_POSPACE_QUALITY_V1", plot_id, challenge])
}

/// The digest a `PoSpace` authority signs.
#[must_use]
pub(crate) fn pospace_commit_signing_message(
    chain_id: u64,
    domain_id: DomainId,
    plot_id: Hash32,
    quality_bits: u32,
    commitment: &DomainCommitment,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(21 + 8 + 8 + 32 + 4 + 256);
    msg.extend_from_slice(b"BDLM_POSPACE_COMMIT_V1");
    msg.extend_from_slice(&chain_id.to_le_bytes());
    msg.extend_from_slice(&domain_id.to_le_bytes());
    msg.extend_from_slice(&plot_id);
    msg.extend_from_slice(&quality_bits.to_le_bytes());
    msg.extend_from_slice(&poa_commit_signing_message(chain_id, domain_id, commitment));
    msg
}

/// The (`Ed25519 + ML-DSA-87`) digest a post-quantum DAG authority signs.
/// WIRING: domain producer signing surface paired with `verify_dag_paired_quorum_finality`.
#[must_use]
pub fn dag_pq_commit_digest(
    chain_id: u64,
    domain_id: DomainId,
    round: u64,
    anchor: Hash32,
    parent_anchor: Hash32,
    commitment: &DomainCommitment,
) -> Hash32 {
    let body = dag_commit_signing_message(
        chain_id,
        domain_id,
        round,
        anchor,
        parent_anchor,
        commitment,
    );
    crate::core::hash::hash_fields_bytes(&[b"BDLM_DAG_PQ_COMMIT_V1", &body])
}

/// The (`Ed25519 + ML-DSA-87`) digest a post-quantum `PoH` authority signs.
/// WIRING: domain producer signing surface paired with `verify_poh_pq_ladder_finality`.
#[must_use]
pub fn poh_pq_commit_digest(
    chain_id: u64,
    domain_id: DomainId,
    ladder_root: Hash32,
    first_tick: Hash32,
    commitment: &DomainCommitment,
) -> Hash32 {
    let body = poh_commit_signing_message(chain_id, domain_id, ladder_root, commitment);
    crate::core::hash::hash_fields_bytes(&[b"BDLM_POH_PQ_COMMIT_V1", &first_tick, &body])
}

/// The (`Ed25519 + ML-DSA-87`) digest signed by both the plot owner and
/// the authority quorum in [`FinalityProof::PospacePq`], binding `prover` so a
/// valid plot response cannot be transplanted across authority identities.
/// WIRING: domain producer signing surface paired with `verify_pospace_pq_quality_finality`.
#[must_use]
pub fn pospace_pq_commit_digest(
    chain_id: u64,
    domain_id: DomainId,
    prover: &crate::core::address::Address,
    plot_id: Hash32,
    quality_bits: u32,
    commitment: &DomainCommitment,
) -> Hash32 {
    let body =
        pospace_commit_signing_message(chain_id, domain_id, plot_id, quality_bits, commitment);
    crate::core::hash::hash_fields_bytes(&[b"BDLM_POSPACE_PQ_COMMIT_V1", prover.as_bytes(), &body])
}

/// Post-quantum agreement half for `DagPq`, `PohPq`, and `PospacePq`: distinct
/// (`Ed25519 + ML-DSA-87`) authorities matching the domain's
/// registered [`poa_pq_authority_set_hash`], verified against `registry`.
fn dag_family_pq_quorum(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    authorities: &[PoAAuthorityKey],
    signatures: &[PoAAuthoritySignature],
    digest: &Hash32,
    label: &str,
) -> Result<FinalityStatus, FinalityError> {
    if domain.validator_set_hash == [0u8; 32] {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} domain {} has no registered authority set hash",
            domain.id
        )));
    }
    if authorities.is_empty() {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority set is empty"
        )));
    }
    if authorities.len() > DAG_FAMILY_MAX_AUTHORITIES {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority set declares {} members, maximum is {DAG_FAMILY_MAX_AUTHORITIES}",
            authorities.len()
        )));
    }
    if signatures.is_empty() {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority signature list is empty"
        )));
    }
    let mut keys: std::collections::BTreeMap<crate::core::address::Address, &[u8]> =
        std::collections::BTreeMap::new();
    for entry in authorities {
        if keys
            .insert(entry.authority, entry.public_key.as_slice())
            .is_some()
        {
            return Ok(FinalityStatus::Rejected(format!(
                "{label} authority set repeats a member"
            )));
        }
    }
    let set_hash = poa_pq_authority_set_hash(domain, authorities)?;
    if set_hash != domain.validator_set_hash {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority set does not match registered domain validator_set_hash"
        )));
    }
    if commitment.validator_set_hash != [0u8; 32] && commitment.validator_set_hash != set_hash {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} commitment validator_set_hash disagrees with authority set"
        )));
    }
    let mut valid_signers: std::collections::BTreeSet<crate::core::address::Address> =
        std::collections::BTreeSet::new();
    for sig in signatures {
        let Some(public_key) = keys.get(&sig.authority) else {
            return Ok(FinalityStatus::Rejected(format!(
                "{label} authority signature from a non-authority"
            )));
        };
        if !valid_signers.insert(sig.authority) {
            return Ok(FinalityStatus::Rejected(format!(
                "{label} duplicate authority signature"
            )));
        }
        if let Err(err) = crate::consensus::authority_signature::verify_poa(
            registry,
            sig.authority.as_bytes(),
            public_key,
            digest,
            &sig.signature,
        ) {
            return Ok(FinalityStatus::Rejected(format!(
                "{label} authority signature verification failed: {err:?}"
            )));
        }
    }
    let required = (keys.len() as u64 * 2).div_ceil(3) as usize;
    if valid_signers.len() >= required {
        Ok(FinalityStatus::Finalized)
    } else {
        Ok(FinalityStatus::Pending {
            required_depth: required as u64,
            observed_depth: valid_signers.len() as u64,
        })
    }
}

/// Refuse a classical quorum proof whose one signature scheme the chain
/// disabled: whoever breaks the curve signs for every member.
fn reject_retired_scheme(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    scheme: SchemeId,
    label: &str,
) -> Option<FinalityStatus> {
    (!registry.scheme_verifies(scheme)).then(|| {
        FinalityStatus::Rejected(format!(
            "{label} proof is signed with {}, a scheme retired by registry",
            scheme.short_name().unwrap_or("an unknown scheme")
        ))
    })
}

/// The agreement half every classical DAG-family proof shares: distinct registered
/// authorities, real signatures over one message, two thirds of the set.
///
/// Returns a status rather than a boolean so a short quorum is `Pending` (the
/// commitment is not wrong, it is not yet agreed) while a forged or
/// unregistered signature is `Rejected`.
fn dag_family_quorum(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    authorities: &[crate::core::address::Address],
    signatures: &[PoAAuthoritySignature],
    msg: &[u8],
    label: &str,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_retired_scheme(registry, SchemeId::ED25519, label) {
        return Ok(rejected);
    }
    if authorities.is_empty() {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority set is empty"
        )));
    }
    if authorities.len() > DAG_FAMILY_MAX_AUTHORITIES {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority set declares {} members, maximum is {DAG_FAMILY_MAX_AUTHORITIES}",
            authorities.len()
        )));
    }
    let authority_set: std::collections::BTreeSet<crate::core::address::Address> =
        authorities.iter().copied().collect();
    if authority_set.len() != authorities.len() {
        return Ok(FinalityStatus::Rejected(format!(
            "{label} authority set repeats a member"
        )));
    }
    if let Some(rejected) = reject_unregistered_poa_authorities(domain, &authority_set, label)? {
        return Ok(rejected);
    }
    if let Some(refusal) = padded_signature_list(label, signatures, authority_set.len()) {
        return Ok(FinalityStatus::Rejected(refusal));
    }

    let mut valid_signers: std::collections::BTreeSet<crate::core::address::Address> =
        std::collections::BTreeSet::new();
    for sig in signatures {
        if !authority_set.contains(&sig.authority) {
            return Ok(FinalityStatus::Rejected(format!(
                "{label} signature from a non-authority"
            )));
        }
        if crate::crypto::primitives::verify_signature(
            msg,
            &sig.signature,
            sig.authority.as_bytes(),
        )
        .is_err()
        {
            return Ok(FinalityStatus::Rejected(format!(
                "{label} signature verification failed"
            )));
        }
        valid_signers.insert(sig.authority);
    }

    let required = (authority_set.len() as u64 * 2).div_ceil(3) as usize;
    if valid_signers.len() >= required {
        Ok(FinalityStatus::Finalized)
    } else {
        Ok(FinalityStatus::Pending {
            required_depth: required as u64,
            observed_depth: valid_signers.len() as u64,
        })
    }
}

/// DAG structural finality: a two-thirds vote on an anchor derived from the
/// commitment and tied to the commitment's parent.
/// Convenience: called by `DagFinalityAdapter::verify_finality` and exposed for direct verifier calls.
///
/// # Errors
///
/// The proof is not a DAG proof, or a registered authority set cannot be read.
fn verify_dag_anchor_finality_in(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }
    let FinalityProof::Dag {
        round,
        anchor,
        parent_anchor,
        authorities,
        signatures,
    } = proof
    else {
        return Err(FinalityError(
            "Expected DAG structural finality proof".into(),
        ));
    };

    if *parent_anchor == *anchor {
        return Ok(FinalityStatus::Rejected(
            "DAG anchor points at itself".into(),
        ));
    }
    // The anchor must extend the parent the commitment names: otherwise the
    // votes cover a DAG position that is not the one this commitment
    // continues, and the DAG could be re-walked to a different tip.
    if *parent_anchor != commitment.parent_domain_block_hash {
        return Ok(FinalityStatus::Rejected(
            "DAG parent anchor does not match the commitment parent".into(),
        ));
    }
    let derived = dag_anchor_hash(
        domain.domain_chain_id,
        domain.id,
        *round,
        *parent_anchor,
        commitment.domain_block_hash,
    );
    if derived != *anchor {
        return Ok(FinalityStatus::Rejected(
            "DAG anchor is not derived from the committed block".into(),
        ));
    }

    let msg = dag_commit_signing_message(
        domain.domain_chain_id,
        domain.id,
        *round,
        *anchor,
        *parent_anchor,
        commitment,
    );
    dag_family_quorum(registry, domain, authorities, signatures, &msg, "DAG")
}

fn verify_dag_paired_quorum_finality(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }
    let FinalityProof::DagPq {
        round,
        anchor,
        parent_anchor,
        authorities,
        signatures,
    } = proof
    else {
        return Err(FinalityError(
            "Expected DAG PQ structural finality proof".into(),
        ));
    };
    if *parent_anchor == *anchor {
        return Ok(FinalityStatus::Rejected(
            "DAG PQ anchor points at itself".into(),
        ));
    }
    if *parent_anchor != commitment.parent_domain_block_hash {
        return Ok(FinalityStatus::Rejected(
            "DAG PQ parent anchor does not match the commitment parent".into(),
        ));
    }
    let derived = dag_anchor_hash(
        domain.domain_chain_id,
        domain.id,
        *round,
        *parent_anchor,
        commitment.domain_block_hash,
    );
    if derived != *anchor {
        return Ok(FinalityStatus::Rejected(
            "DAG PQ anchor is not derived from the committed block".into(),
        ));
    }
    let digest = dag_pq_commit_digest(
        domain.domain_chain_id,
        domain.id,
        *round,
        *anchor,
        *parent_anchor,
        commitment,
    );
    dag_family_pq_quorum(
        registry,
        domain,
        commitment,
        authorities,
        signatures,
        &digest,
        "DAG PQ",
    )
}

/// `PoH` structural finality: a hash ladder recomputed tick by tick, plus a
/// two-thirds vote on a root that binds the ladder to the commitment.
/// Convenience: called by `PohFinalityAdapter::verify_finality` and exposed for direct verifier calls.
///
/// # Errors
///
/// The proof is not a `PoH` proof.
fn verify_poh_ladder_finality_in(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }
    let FinalityProof::Poh {
        chain,
        authorities,
        signatures,
    } = proof
    else {
        return Err(FinalityError(
            "Expected PoH structural finality proof".into(),
        ));
    };

    // A one-tick "ladder" proves no ordering at all: the first element is the
    // seed the submitter already chose.
    if chain.len() < 2 {
        return Ok(FinalityStatus::Rejected(
            "PoH finality proof carries no hashed steps".into(),
        ));
    }
    if chain.len() > DAG_FAMILY_MAX_POH_TICKS {
        return Ok(FinalityStatus::Rejected(format!(
            "PoH finality proof carries {} ticks, maximum is {DAG_FAMILY_MAX_POH_TICKS}",
            chain.len()
        )));
    }
    for index in 1..chain.len() {
        if poh_next_tick(&chain[index - 1]) != chain[index] {
            return Ok(FinalityStatus::Rejected(format!(
                "PoH tick {index} does not hash the previous tick"
            )));
        }
    }

    let last = chain[chain.len() - 1];
    let root = poh_ladder_root(
        domain.domain_chain_id,
        domain.id,
        commitment.domain_block_hash,
        last,
        chain.len() as u64,
    );
    let msg = poh_commit_signing_message(domain.domain_chain_id, domain.id, root, commitment);
    dag_family_quorum(registry, domain, authorities, signatures, &msg, "PoH")
}

fn verify_poh_pq_ladder_finality(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }
    let FinalityProof::PohPq {
        chain,
        authorities,
        signatures,
    } = proof
    else {
        return Err(FinalityError(
            "Expected PoH PQ structural finality proof".into(),
        ));
    };
    if chain.len() < 2 {
        return Ok(FinalityStatus::Rejected(
            "PoH PQ finality proof carries no hashed steps".into(),
        ));
    }
    if chain.len() > DAG_FAMILY_MAX_POH_TICKS {
        return Ok(FinalityStatus::Rejected(format!(
            "PoH PQ finality proof carries {} ticks, maximum is {DAG_FAMILY_MAX_POH_TICKS}",
            chain.len()
        )));
    }
    if commitment.domain_height > 1 && chain[0] != commitment.parent_domain_block_hash {
        return Ok(FinalityStatus::Rejected(
            "PoH PQ ladder seed does not match the commitment parent block hash".into(),
        ));
    }
    for index in 1..chain.len() {
        if poh_next_tick(&chain[index - 1]) != chain[index] {
            return Ok(FinalityStatus::Rejected(format!(
                "PoH PQ ladder broken at tick {index}"
            )));
        }
    }
    let last = chain[chain.len() - 1];
    let root = poh_ladder_root(
        domain.domain_chain_id,
        domain.id,
        commitment.domain_block_hash,
        last,
        chain.len() as u64,
    );
    let digest = poh_pq_commit_digest(
        domain.domain_chain_id,
        domain.id,
        root,
        chain[0],
        commitment,
    );
    dag_family_pq_quorum(
        registry,
        domain,
        commitment,
        authorities,
        signatures,
        &digest,
        "PoH PQ",
    )
}

/// `PoSpace` structural finality: a plot quality recomputed from a challenge
/// nobody chose, the plot owner's signature over the commitment, and the
/// authority quorum.
/// Convenience: called by `PospaceFinalityAdapter::verify_finality` and exposed for direct verifier calls.
///
/// # Errors
///
/// The proof is not a `PoSpace` proof.
fn verify_pospace_quality_finality_in(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }
    let FinalityProof::Pospace {
        prover,
        plot_id,
        quality_bits,
        prover_signature,
        authorities,
        signatures,
    } = proof
    else {
        return Err(FinalityError(
            "Expected PoSpace structural finality proof".into(),
        ));
    };

    let derived_plot = pospace_plot_id(prover, &domain.config_hash);
    if derived_plot != *plot_id {
        return Ok(FinalityStatus::Rejected(
            "PoSpace plot id is not derived from the prover and the domain configuration".into(),
        ));
    }
    let challenge = pospace_challenge(domain, commitment);
    let quality = pospace_quality(plot_id, &challenge);
    let observed_bits = leading_zero_bits(&quality);
    if observed_bits < DAG_FAMILY_QUALITY_BITS {
        return Ok(FinalityStatus::Pending {
            required_depth: u64::from(DAG_FAMILY_QUALITY_BITS),
            observed_depth: u64::from(observed_bits),
        });
    }
    if *quality_bits != observed_bits {
        return Ok(FinalityStatus::Rejected(format!(
            "PoSpace proof declares {quality_bits} quality bits but the plot reaches {observed_bits}"
        )));
    }

    // The prover must be one of the domain's registered authorities: a plot
    // held by an outsider buys no standing in this domain's agreement.
    let authority_set: std::collections::BTreeSet<crate::core::address::Address> =
        authorities.iter().copied().collect();
    if !authority_set.contains(prover) {
        return Ok(FinalityStatus::Rejected(
            "PoSpace prover is not a member of the declared authority set".into(),
        ));
    }
    // Ownership of the plot: the key the plot was derived from signs the
    // commitment binding message, so a stolen plot id is not enough.
    let commit_msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, commitment);
    if crate::crypto::primitives::verify_signature(&commit_msg, prover_signature, prover.as_bytes())
        .is_err()
    {
        return Ok(FinalityStatus::Rejected(
            "PoSpace prover signature does not cover the commitment".into(),
        ));
    }

    let msg = pospace_commit_signing_message(
        domain.domain_chain_id,
        domain.id,
        *plot_id,
        *quality_bits,
        commitment,
    );
    dag_family_quorum(registry, domain, authorities, signatures, &msg, "PoSpace")
}

fn verify_pospace_pq_quality_finality(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> Result<FinalityStatus, FinalityError> {
    if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
        return Ok(rejected);
    }
    let FinalityProof::PospacePq {
        prover,
        plot_id,
        quality_bits,
        prover_signature,
        authorities,
        signatures,
    } = proof
    else {
        return Err(FinalityError(
            "Expected PoSpace PQ structural finality proof".into(),
        ));
    };
    let derived_plot = pospace_plot_id(prover, &domain.config_hash);
    if derived_plot != *plot_id {
        return Ok(FinalityStatus::Rejected(
            "PoSpace PQ plot id is not derived from the prover and the domain configuration".into(),
        ));
    }
    let challenge = pospace_challenge(domain, commitment);
    let quality = pospace_quality(plot_id, &challenge);
    let observed_bits = leading_zero_bits(&quality);
    if observed_bits < DAG_FAMILY_QUALITY_BITS {
        return Ok(FinalityStatus::Pending {
            required_depth: u64::from(DAG_FAMILY_QUALITY_BITS),
            observed_depth: u64::from(observed_bits),
        });
    }
    if *quality_bits != observed_bits {
        return Ok(FinalityStatus::Rejected(format!(
            "PoSpace PQ proof declares {quality_bits} quality bits but the plot reaches {observed_bits}"
        )));
    }
    let Some(prover_entry) = authorities.iter().find(|entry| entry.authority == *prover) else {
        return Ok(FinalityStatus::Rejected(
            "PoSpace PQ prover is not a member of the declared authority set".into(),
        ));
    };
    let digest = pospace_pq_commit_digest(
        domain.domain_chain_id,
        domain.id,
        prover,
        *plot_id,
        *quality_bits,
        commitment,
    );
    if let Err(err) = crate::consensus::authority_signature::verify_poa(
        registry,
        prover.as_bytes(),
        &prover_entry.public_key,
        &digest,
        prover_signature,
    ) {
        return Ok(FinalityStatus::Rejected(format!(
            "PoSpace PQ prover authority signature failed: {err:?}"
        )));
    }
    dag_family_pq_quorum(
        registry,
        domain,
        commitment,
        authorities,
        signatures,
        &digest,
        "PoSpace PQ",
    )
}

/// DAG finality adapter: verifies cryptographic quorum certificates over DAG tip commitments.
#[derive(Debug, Clone, Default)]
pub struct DagFinalityAdapter;

impl DomainFinalityAdapter for DagFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "dag-tip-vote-v1"
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::Dag { .. } => {
                vec![ObservedScheme::Scheme(
                    crate::crypto::scheme::SchemeId::ED25519,
                )]
            }
            FinalityProof::DagPq { .. } => vec![
                ObservedScheme::Scheme(crate::crypto::scheme::SchemeId::ED25519),
                ObservedScheme::Scheme(crate::crypto::scheme::SchemeId::ML_DSA_87),
            ],
            _ => BftFinalityAdapter::default().observed_schemes(proof),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }
        match proof {
            FinalityProof::Bft { .. } | FinalityProof::BftPq { .. } => {
                BftFinalityAdapter::default().verify_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::Raw(_) => Ok(FinalityStatus::Rejected(
                "DAG finality requires a verified BFT or PQ quorum certificate; raw bytes are refused"
                    .into(),
            )),
            FinalityProof::Dag { .. } => {
                verify_dag_anchor_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::DagPq { .. } => {
                verify_dag_paired_quorum_finality(registry, domain, commitment, proof)
            }
            _ => Err(FinalityError("Expected DAG quorum finality proof".into())),
        }
    }
}

/// `PoH` finality adapter: verifies `PoH` parent-hash linkage and cryptographic quorum finality.
#[derive(Debug, Clone, Default)]
pub struct PohFinalityAdapter;

impl DomainFinalityAdapter for PohFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "poh-hash-chain-v1"
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::PoS { .. } | FinalityProof::PoSPq { .. } => {
                PoSFinalityAdapter.observed_schemes(proof)
            }
            FinalityProof::Bft { .. } | FinalityProof::BftPq { .. } => {
                BftFinalityAdapter::default().observed_schemes(proof)
            }
            FinalityProof::Poh { .. } => {
                vec![ObservedScheme::Scheme(
                    crate::crypto::scheme::SchemeId::ED25519,
                )]
            }
            FinalityProof::PohPq { .. } => vec![
                ObservedScheme::Scheme(crate::crypto::scheme::SchemeId::ED25519),
                ObservedScheme::Scheme(crate::crypto::scheme::SchemeId::ML_DSA_87),
            ],
            _ => Vec::new(),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }
        if commitment.domain_height > 1 && commitment.parent_domain_block_hash == [0u8; 32] {
            return Ok(FinalityStatus::Rejected(
                "PoH commitment above height 1 must bind a non-zero parent block hash".into(),
            ));
        }
        // The quorum arm's PoH half used to call
        // `verify_poh_sequence(&block_hash, height, 0, &block_hash)`, i.e. zero
        // steps from the end hash to itself. That is true for every 32-byte
        // value and checked nothing while reading as if it did.
        //
        // What a `poh-hash-chain-v1` adapter owes on this arm is that the
        // commitment's block hash is the PoH digest its parent's digest
        // advances to over the domain's slot budget, so a finalized PoH
        // commitment neither picks its parent after the fact nor claims a slot
        // that no hash chain produced. The structural `Poh` ladder arm below
        // does not need this check: it verifies a full hash chain of its own and
        // binds it to `domain_block_hash` through `poh_ladder_root`.
        // The guard is scoped to what this proof does not itself bind. A PoH
        // ladder (`FinalityProof::Poh`) and a PoA quorum over the whole
        // commitment both sign `parent_domain_block_hash`, so a re-pointed
        // parent is already refused by them; the parent-derivation check is
        // for the delegated quorums (BFT, PoS) whose certificate signs only a
        // height and a hash. The scope comes from `FinalityProof::shape`, the
        // table settlement holds this same fact to, rather than a hardcoded
        // variant list that drifts from it.
        if proof.shape().binds & crate::domain::finality_proof_model::BINDS_PARENT_HASH == 0
            && !crate::consensus::poh::verify_commitment_poh_sequence(
                &commitment.parent_domain_block_hash,
                commitment.domain_height,
                &commitment.domain_block_hash,
                crate::consensus::poh::HASHES_PER_SLOT,
            )
        {
            return Ok(FinalityStatus::Rejected(
                "PoH commitment does not continue the parent digest over a full slot".into(),
            ));
        }
        match proof {
            FinalityProof::Bft { .. } | FinalityProof::BftPq { .. } => {
                BftFinalityAdapter::default().verify_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::PoS { .. } | FinalityProof::PoSPq { .. } => {
                PoSFinalityAdapter.verify_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::Raw(_) => Ok(FinalityStatus::Rejected(
                "PoH finality requires a verified BFT or PoS quorum certificate; raw bytes are refused"
                    .into(),
            )),
            FinalityProof::Poh { .. } => {
                verify_poh_ladder_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::PohPq { .. } => {
                verify_poh_pq_ladder_finality(registry, domain, commitment, proof)
            }
            _ => Err(FinalityError("Expected PoH quorum finality proof".into())),
        }
    }
}

/// `PoSpace` finality adapter: verifies plot challenge-response binding and quorum finality.
#[derive(Debug, Clone, Default)]
pub struct PospaceFinalityAdapter;

impl DomainFinalityAdapter for PospaceFinalityAdapter {
    fn adapter_name(&self) -> &'static str {
        "pospace-plot-v1"
    }

    fn observed_schemes(&self, proof: &FinalityProof) -> Vec<ObservedScheme> {
        match proof {
            FinalityProof::PoA { .. } | FinalityProof::PoAPq { .. } => {
                PoAFinalityAdapter::default().observed_schemes(proof)
            }
            FinalityProof::Bft { .. } | FinalityProof::BftPq { .. } => {
                BftFinalityAdapter::default().observed_schemes(proof)
            }
            FinalityProof::Pospace { .. } => {
                vec![ObservedScheme::Scheme(
                    crate::crypto::scheme::SchemeId::ED25519,
                )]
            }
            FinalityProof::PospacePq { .. } => vec![
                ObservedScheme::Scheme(crate::crypto::scheme::SchemeId::ED25519),
                ObservedScheme::Scheme(crate::crypto::scheme::SchemeId::ML_DSA_87),
            ],
            _ => Vec::new(),
        }
    }

    fn verify_finality_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
        proof: &FinalityProof,
    ) -> Result<FinalityStatus, FinalityError> {
        if let Some(rejected) = reject_commitment_domain_mismatch(domain, commitment) {
            return Ok(rejected);
        }
        // The quorum arm's plot half used to compute
        // `compute_plot_response(block_hash, state_root)` and hand that value
        // back to a verifier that recomputed the same digest from the same
        // pair - `H(x, y) == H(x, y)`, true for every non-zero pair and
        // therefore no check at all: any height, any roots, any parent
        // finalized. That tautological door is gone; the check below stands.
        //
        // What is checked here is the binding the `pospace-plot-v1` adapter must
        // make and can check from the commitment alone: the block hash is the
        // plot response for the challenge the commitment's own parent and
        // height derive. The structural `Pospace` arm below does not need this
        // check: it derives its challenge from the commitment, verifies the plot
        // owner's signature over it, and requires the quality it computes to
        // reach the registered bit floor.
        // Scoped the same way as the PoH guard above: a PoSpace plot response
        // or a PoA quorum over the whole commitment binds the parent hash
        // already, so only a delegated quorum needs the parent-derived
        // challenge checked on its behalf.
        if proof.shape().binds & crate::domain::finality_proof_model::BINDS_PARENT_HASH == 0
            && !crate::consensus::pospace::verify_commitment_plot_response(
                &commitment.parent_domain_block_hash,
                commitment.domain_height,
                &commitment.state_root,
                &commitment.domain_block_hash,
            )
        {
            return Ok(FinalityStatus::Rejected(
                "PoSpace commitment does not bind a plot response to its parent-derived challenge"
                    .into(),
            ));
        }
        match proof {
            FinalityProof::PoA { .. } | FinalityProof::PoAPq { .. } => {
                PoAFinalityAdapter::default().verify_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::Bft { .. } | FinalityProof::BftPq { .. } => {
                BftFinalityAdapter::default().verify_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::Raw(_) => Ok(FinalityStatus::Rejected(
                "PoSpace finality requires a verified authority or BFT quorum certificate; raw bytes are refused"
                    .into(),
            )),
            FinalityProof::Pospace { .. } => {
                verify_pospace_quality_finality_in(registry, domain, commitment, proof)
            }
            FinalityProof::PospacePq { .. } => {
                verify_pospace_pq_quality_finality(registry, domain, commitment, proof)
            }
            _ => Err(FinalityError("Expected PoSpace quorum finality proof".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::finality::FinalityCert;
    use crate::domain::default_domain;
    use crate::domain::types::{ConsensusKind, DomainCommitment};

    fn commitment(kind: ConsensusKind) -> DomainCommitment {
        DomainCommitment {
            domain_id: 1,
            domain_height: 10,
            domain_block_hash: [1u8; 32],
            parent_domain_block_hash: [0u8; 32],
            state_root: [2u8; 32],
            tx_root: [3u8; 32],
            event_root: [4u8; 32],
            finality_proof_hash: [5u8; 32],
            consensus_kind: kind,
            validator_set_hash: [6u8; 32],
            timestamp_ms: 123,
            sequence: 0,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        }
    }

    // --- Bitcoin SPV adapter (bitcoin-spv-v1) --------------------------------

    /// Regtest-style compact target: size 32, mantissa `0x7fffff`. The target
    /// is `0x7fffff << 232`, so a valid hash needs one leading zero bit and
    /// each header is worth `2^24 / 0x7fffff = 2` units of chainwork. Mining
    /// averages two nonces and is deterministic from the fixture fields.
    const BITCOIN_TEST_BITS: u32 = 0x207f_ffff;

    fn bitcoin_target() -> [u8; 32] {
        decode_compact_bits(BITCOIN_TEST_BITS)
            .expect("regtest bits decode")
            .0
    }

    fn bitcoin_work() -> u128 {
        decode_compact_bits(BITCOIN_TEST_BITS)
            .expect("regtest bits decode")
            .1
    }

    fn mine_bitcoin_header(prev_hash: Hash32, height: u64, timestamp: u32) -> BitcoinHeader {
        let mut header = BitcoinHeader {
            version: 1,
            prev_hash,
            merkle_root: [7u8; 32],
            timestamp,
            bits: BITCOIN_TEST_BITS,
            nonce: 0,
            height,
        };
        let target = bitcoin_target();
        loop {
            let mut hash = header.block_hash();
            hash.reverse();
            if hash.as_slice() <= target.as_slice() {
                return header;
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
    }

    /// A header that deliberately misses its own target (exists for the
    /// negative case; about half of nonces qualify).
    fn mine_header_missing_target(prev_hash: Hash32, height: u64, timestamp: u32) -> BitcoinHeader {
        let mut header = BitcoinHeader {
            version: 1,
            prev_hash,
            merkle_root: [7u8; 32],
            timestamp,
            bits: BITCOIN_TEST_BITS,
            nonce: 0,
            height,
        };
        let target = bitcoin_target();
        loop {
            let mut hash = header.block_hash();
            hash.reverse();
            if hash.as_slice() > target.as_slice() {
                return header;
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
    }

    fn bitcoin_domain(min_confirmations: u64) -> ConsensusDomain {
        crate::domain::default_domain(
            9,
            ConsensusKind::PoW,
            45262,
            crate::domain::types::BITCOIN_SPV_ADAPTER,
            min_confirmations,
        )
    }

    /// The commitment a window of Bitcoin headers must bind: the target
    /// header's hash, parent, merkle root and timestamp, and nothing a
    /// Bitcoin header cannot speak for (state and event roots stay zero).
    fn bitcoin_commitment(headers: &[BitcoinHeader]) -> DomainCommitment {
        let target = &headers[0];
        let mut commitment = commitment(ConsensusKind::PoW);
        commitment.domain_id = 9;
        commitment.domain_height = target.height;
        commitment.domain_block_hash = target.block_hash();
        commitment.parent_domain_block_hash = target.prev_hash;
        commitment.state_root = [0u8; 32];
        commitment.event_root = [0u8; 32];
        commitment.tx_root = target.merkle_root;
        commitment.timestamp_ms = u128::from(target.timestamp) * 1000;
        commitment
    }

    fn linked_window(len: usize) -> Vec<BitcoinHeader> {
        let mut headers = Vec::with_capacity(len);
        let mut prev = [1u8; 32];
        for offset in 0..len {
            let header = mine_bitcoin_header(
                prev,
                10 + offset as u64,
                1_700_000_000u32 + u32::try_from(offset).expect("window offset fits u32"),
            );
            prev = header.block_hash();
            headers.push(header);
        }
        headers
    }

    #[test]
    fn bitcoin_spv_finalizes_a_linked_window_at_the_commitment() {
        let domain = bitcoin_domain(2);
        let headers = linked_window(2);
        let commitment = bitcoin_commitment(&headers);
        let adapter = BitcoinSpvFinalityAdapter;

        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("window verifies");
        assert!(
            matches!(status, FinalityStatus::Finalized),
            "expected Finalized, got {status:?}"
        );
        // Two regtest headers are worth 2 units each; the default floor is 4.
        assert!(bitcoin_work() * 2 >= domain.pow_parameters.as_ref().unwrap().min_cumulative_work);
    }

    #[test]
    fn bitcoin_spv_rejects_a_broken_parent_link() {
        let domain = bitcoin_domain(2);
        let mut headers = linked_window(2);
        headers[1].prev_hash = [9u8; 32];
        // Re-mine so the header still meets its own target: the refusal is
        // the link, not the proof-of-work.
        let retargeted = mine_bitcoin_header(
            headers[1].prev_hash,
            headers[1].height,
            headers[1].timestamp,
        );
        headers[1] = retargeted;
        let commitment = bitcoin_commitment(&headers);
        let adapter = BitcoinSpvFinalityAdapter;

        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("refusal is a status, not an error");
        assert!(
            matches!(status, FinalityStatus::Rejected(_)),
            "expected Rejected, got {status:?}"
        );
    }

    fn window_with_timestamps(timestamps: &[u32]) -> Vec<BitcoinHeader> {
        let mut headers = Vec::with_capacity(timestamps.len());
        let mut prev = [1u8; 32];
        for (offset, timestamp) in timestamps.iter().enumerate() {
            let header = mine_bitcoin_header(prev, 10 + offset as u64, *timestamp);
            prev = header.block_hash();
            headers.push(header);
        }
        headers
    }

    fn judge_window(headers: Vec<BitcoinHeader>) -> FinalityStatus {
        let domain = bitcoin_domain(6);
        let commitment = bitcoin_commitment(&headers);
        BitcoinSpvFinalityAdapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("a window is judged, not errored")
    }

    fn bitcoin_spv_finalizes_a_window_whose_timestamps_step_back_above_the_median() {
        // Bitcoin only requires `timestamp > median(previous 11)`, so a header
        // may carry a smaller timestamp than its parent (3.4% of recent mainnet
        // parent links do) and still be consensus-valid.
        let base = 1_700_000_000u32;
        let mut timestamps: Vec<u32> = (0..8u32).map(|i| base + i * 600).collect();
        timestamps[3] = timestamps[2] - 120;
        timestamps[7] = timestamps[6] - 120;
        let status = judge_window(window_with_timestamps(&timestamps));
        assert!(
            matches!(status, FinalityStatus::Finalized),
            "expected Finalized, got {status:?}"
        );
    }

    fn bitcoin_spv_rejects_a_timestamp_at_or_below_the_implied_median_floor() {
        // Six known predecessors force the median of the eleven before the
        // next header to be at least the smallest of them, so that value is
        // refused and one second above it is not.
        let base = 1_700_000_000u32;
        let mut timestamps: Vec<u32> = (0..7u32).map(|i| base + i * 600).collect();
        timestamps[6] = base;
        let status = judge_window(window_with_timestamps(&timestamps));
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("median-time-past")),
            "expected a median-time-past rejection, got {status:?}"
        );
        timestamps[6] = base + 1;
        let status = judge_window(window_with_timestamps(&timestamps));
        assert!(
            matches!(status, FinalityStatus::Finalized),
            "expected Finalized, got {status:?}"
        );
    }

    #[test]
    fn bitcoin_spv_rejects_a_header_below_its_target() {
        let domain = bitcoin_domain(2);
        let mut headers = linked_window(2);
        headers[1] = mine_header_missing_target(
            headers[0].block_hash(),
            headers[1].height,
            headers[1].timestamp,
        );
        let commitment = bitcoin_commitment(&headers);
        let adapter = BitcoinSpvFinalityAdapter;

        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("refusal is a status, not an error");
        assert!(
            matches!(status, FinalityStatus::Rejected(_)),
            "expected Rejected, got {status:?}"
        );
        bitcoin_spv_finalizes_a_window_whose_timestamps_step_back_above_the_median();
        bitcoin_spv_rejects_a_timestamp_at_or_below_the_implied_median_floor();
    }

    #[test]
    fn bitcoin_spv_binds_the_commitment_and_refuses_a_state_root() {
        let domain = bitcoin_domain(2);
        let headers = linked_window(2);
        let adapter = BitcoinSpvFinalityAdapter;

        // Wrong block hash.
        let mut commitment = bitcoin_commitment(&headers);
        commitment.domain_block_hash = [0xAA; 32];
        let status = adapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::BitcoinSpv {
                    headers: headers.clone(),
                },
            )
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));

        // Wrong height.
        let mut commitment = bitcoin_commitment(&headers);
        commitment.domain_height += 1;
        let status = adapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::BitcoinSpv {
                    headers: headers.clone(),
                },
            )
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));

        // A Bitcoin header cannot speak for a state root.
        let mut commitment = bitcoin_commitment(&headers);
        commitment.state_root = [2u8; 32];
        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));
    }

    #[test]
    fn bitcoin_spv_refuses_malformed_compact_bits_and_foreign_proofs() {
        let domain = bitcoin_domain(2);
        let mut headers = linked_window(2);
        let commitment = bitcoin_commitment(&headers);
        let adapter = BitcoinSpvFinalityAdapter;

        // Sign bit set (Bitcoin treats it as negative / invalid).
        headers[0].bits = 0x1d80_ffff;
        let status = adapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::BitcoinSpv {
                    headers: headers.clone(),
                },
            )
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));
        headers[0].bits = BITCOIN_TEST_BITS;

        // A proof built for the other PoW adapter is refused outright.
        let foreign = adapter.verify_finality(
            &domain,
            &commitment,
            &FinalityProof::PoWHeaderChain { headers: vec![] },
        );
        assert!(foreign.is_err());

        // And the bounded leading-zero adapter refuses a Bitcoin window.
        let bounded = PoWHeaderChainFinalityAdapter.verify_finality(
            &domain,
            &commitment,
            &FinalityProof::BitcoinSpv { headers },
        );
        assert!(bounded.is_err());
    }

    #[test]
    fn bitcoin_spv_bounds_depth_window_and_work_floor() {
        let adapter = BitcoinSpvFinalityAdapter;

        // Empty window.
        let domain = bitcoin_domain(1);
        let commitment = DomainCommitment {
            domain_id: 9,
            ..bitcoin_commitment(&linked_window(1))
        };
        let status = adapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::BitcoinSpv { headers: vec![] },
            )
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));

        // One header with two required confirmations: pending, not final.
        let domain = bitcoin_domain(2);
        let headers = linked_window(1);
        let commitment = bitcoin_commitment(&headers);
        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("refusal is a status, not an error");
        assert!(
            matches!(
                status,
                FinalityStatus::Pending {
                    required_depth: 2,
                    observed_depth: 1
                }
            ),
            "expected Pending, got {status:?}"
        );

        // Window above the registered ceiling.
        let mut domain = bitcoin_domain(1);
        domain.pow_parameters = Some(crate::domain::types::PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 120,
            min_cumulative_work: 2,
            max_headers: 2,
        });
        let headers = linked_window(3);
        let commitment = bitcoin_commitment(&headers);
        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));

        // Chainwork below the registered floor.
        let mut domain = bitcoin_domain(1);
        domain.pow_parameters = Some(crate::domain::types::PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 120,
            min_cumulative_work: 100,
            max_headers: 4096,
        });
        let headers = linked_window(1);
        let commitment = bitcoin_commitment(&headers);
        let status = adapter
            .verify_finality(&domain, &commitment, &FinalityProof::BitcoinSpv { headers })
            .expect("refusal is a status, not an error");
        assert!(matches!(status, FinalityStatus::Rejected(_)));
    }

    #[test]
    fn bitcoin_spv_registration_accepts_pow_domains_and_refuses_the_wrong_shape() {
        use crate::domain::registry::ConsensusDomainRegistry;
        use crate::domain::types::POW_HEADER_CHAIN_ADAPTER;

        // A PoW domain under the Bitcoin adapter with parameters registers.
        let mut registry = ConsensusDomainRegistry::new();
        assert!(registry.register(bitcoin_domain(2)).is_ok());

        // A non-PoW kind under the Bitcoin adapter is refused.
        let mut domain = bitcoin_domain(2);
        domain.kind = ConsensusKind::PoA;
        let mut registry = ConsensusDomainRegistry::new();
        assert!(registry.register(domain).is_err());

        // Without pow_parameters it is refused, as the bounded adapter is.
        let mut domain = bitcoin_domain(2);
        domain.pow_parameters = None;
        let mut registry = ConsensusDomainRegistry::new();
        assert!(registry.register(domain).is_err());

        // And a PoW domain with parameters under a third, unknown name is
        // refused: pow_parameters only exist for the two header adapters.
        let mut domain = bitcoin_domain(2);
        domain.finality_adapter = "pow".into();
        let mut registry = ConsensusDomainRegistry::new();
        assert!(registry.register(domain).is_err());
        let mut domain = bitcoin_domain(2);
        domain.finality_adapter = POW_HEADER_CHAIN_ADAPTER.into();
        let mut registry = ConsensusDomainRegistry::new();
        assert!(registry.register(domain).is_ok());
    }

    #[test]
    fn pow_header_chain_rejects_empty_or_short_chain_d3() {
        // The ONLY PoW finality path left is the bounded
        // PoWHeaderChain. The legacy self-declared `FinalityProof::PoW` variant
        // Was removed from the production ISA - a PoW domain finalizes solely
        // Via `PoWHeaderChainFinalityAdapter`.
        let mut domain = default_domain(
            1,
            ConsensusKind::PoW,
            45262,
            crate::domain::types::POW_HEADER_CHAIN_ADAPTER,
            1,
        );
        domain.config_hash = [0u8; 32];
        domain.pow_parameters = Some(crate::domain::types::PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 1,
            max_headers: 8,
        });
        let commitment = commitment(ConsensusKind::PoW);
        let adapter = PoWHeaderChainFinalityAdapter;

        // Empty header chain must be rejected (bounded, not self-declared).
        assert!(matches!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoWHeaderChain { headers: vec![] }
                )
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));

        // A non-PoW proof type is rejected by the PoW adapter. The adapter
        // Returns Err for an unexpected proof variant, so accept both
        // Err (rejection) and Ok(FinalityStatus::Rejected(_)).
        let non_pow = adapter.verify_finality(
            &domain,
            &commitment,
            &FinalityProof::PoA {
                authorities: vec![],
                signatures: vec![],
            },
        );
        assert!(
            matches!(non_pow, Err(_) | Ok(FinalityStatus::Rejected(_))),
            "non-PoW proof must be rejected, got: {non_pow:?}"
        );
    }

    #[test]
    fn pos_bft_poa_and_pow_adapters_refuse_a_commitment_for_another_domain() {
        let commitment = commitment(ConsensusKind::PoS);
        assert_eq!(commitment.domain_id, 1);
        let other = default_domain(7, ConsensusKind::PoS, 45262, "pos-qc-finality", 0);
        let snapshot = ValidatorSetSnapshot::new(0, vec![]);
        let cert = FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash: hex::encode(commitment.domain_block_hash),
            agg_sig_bls: vec![],
            bitmap: vec![],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        let pos = PoSFinalityAdapter
            .verify_finality(
                &other,
                &commitment,
                &FinalityProof::PoS {
                    cert: cert.clone(),
                    validator_snapshot: snapshot.clone(),
                },
            )
            .unwrap();
        let bft = BftFinalityAdapter::default()
            .verify_finality(
                &other,
                &commitment,
                &FinalityProof::Bft {
                    round: 0,
                    commit_hash: commitment.domain_block_hash,
                    cert,
                    validator_snapshot: snapshot,
                },
            )
            .unwrap();
        let poa = PoAFinalityAdapter::default()
            .verify_finality(
                &other,
                &commitment,
                &FinalityProof::PoA {
                    authorities: vec![],
                    signatures: vec![],
                },
            )
            .unwrap();
        let pow = PoWHeaderChainFinalityAdapter
            .verify_finality(
                &other,
                &commitment,
                &FinalityProof::PoWHeaderChain { headers: vec![] },
            )
            .unwrap();
        for status in [pos, bft, poa, pow] {
            match status {
                FinalityStatus::Rejected(reason) => {
                    assert!(reason.contains("Commitment names domain 1"), "{reason}");
                }
                other => panic!("expected a domain mismatch refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn leading_zero_bits_counts_prefix() {
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
        let mut h = [0u8; 32];
        h[0] = 0x0f;
        assert_eq!(leading_zero_bits(&h), 4);
        h[0] = 0x00;
        h[1] = 0x0f;
        assert_eq!(leading_zero_bits(&h), 12);
    }

    fn mine_header(domain: &ConsensusDomain, mut header: PoWHeader) -> (PoWHeader, Hash32) {
        loop {
            let hash = hash_pow_header(domain, &header).unwrap();
            if leading_zero_bits(&hash) >= header.difficulty_bits {
                return (header, hash);
            }
            header.nonce = header.nonce.checked_add(1).expect("test nonce space");
        }
    }

    #[test]
    fn pow_header_chain_recomputes_links_work_and_commitment_binding() {
        let mut domain = default_domain(
            9,
            ConsensusKind::PoW,
            9_001,
            crate::domain::types::POW_HEADER_CHAIN_ADAPTER,
            3,
        );
        domain.pow_parameters = Some(crate::domain::types::PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 3 * (1u128 << 4),
            max_headers: 8,
        });

        let mut commitment = commitment(ConsensusKind::PoW);
        commitment.domain_id = domain.id;
        commitment.domain_height = 10;
        commitment.parent_domain_block_hash = [7u8; 32];
        commitment.state_root = [11u8; 32];
        commitment.tx_root = [12u8; 32];
        commitment.event_root = [13u8; 32];
        commitment.timestamp_ms = 100;

        let (target, target_hash) = mine_header(
            &domain,
            PoWHeader {
                height: commitment.domain_height,
                parent_hash: commitment.parent_domain_block_hash,
                state_root: commitment.state_root,
                tx_root: commitment.tx_root,
                event_root: commitment.event_root,
                timestamp_ms: 100,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        commitment.domain_block_hash = target_hash;

        let (child, child_hash) = mine_header(
            &domain,
            PoWHeader {
                height: 11,
                parent_hash: target_hash,
                state_root: [21u8; 32],
                tx_root: [22u8; 32],
                event_root: [23u8; 32],
                timestamp_ms: 101,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );
        let (tip, _) = mine_header(
            &domain,
            PoWHeader {
                height: 12,
                parent_hash: child_hash,
                state_root: [31u8; 32],
                tx_root: [32u8; 32],
                event_root: [33u8; 32],
                timestamp_ms: 102,
                nonce: 0,
                difficulty_bits: 4,
                hub_echo: None,
            },
        );

        let adapter = PoWHeaderChainFinalityAdapter;
        let proof = FinalityProof::PoWHeaderChain {
            headers: vec![target, child, tip],
        };
        assert_eq!(
            adapter
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Finalized
        );

        let mut broken = proof;
        let FinalityProof::PoWHeaderChain { headers } = &mut broken else {
            unreachable!()
        };
        headers[1].parent_hash = [0xFF; 32];
        assert!(matches!(
            adapter
                .verify_finality(&domain, &commitment, &broken)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    /// Every number a work domain registers is a bound the proof is held to:
    /// at the bound it finalizes, one past it it does not.
    #[test]
    fn pow_header_chain_holds_every_registered_bound() {
        use crate::domain::types::PoWDomainParameters;
        let registered = PoWDomainParameters {
            min_difficulty_bits: 3,
            max_difficulty_bits: 5,
            min_cumulative_work: 3 * (1u128 << 4),
            max_headers: 3,
        };
        let mut domain = default_domain(
            9,
            ConsensusKind::PoW,
            9_001,
            crate::domain::types::POW_HEADER_CHAIN_ADAPTER,
            3,
        );
        domain.pow_parameters = Some(registered.clone());
        // A mined chain from height 10 with the bits, heights and stamps the
        // case names, under a commitment its first header binds.
        let mine = |domain: &ConsensusDomain, shape: &[(u32, u64, u128)]| {
            let mut headers = Vec::new();
            let mut parent_hash = [7u8; 32];
            let mut first = [0u8; 32];
            for (bits, height, timestamp_ms) in shape {
                let (header, hash) = mine_header(
                    domain,
                    PoWHeader {
                        height: *height,
                        parent_hash,
                        state_root: [11u8; 32],
                        tx_root: [12u8; 32],
                        event_root: [13u8; 32],
                        timestamp_ms: *timestamp_ms,
                        nonce: 0,
                        difficulty_bits: *bits,
                        hub_echo: None,
                    },
                );
                if headers.is_empty() {
                    first = hash;
                }
                parent_hash = hash;
                headers.push(header);
            }
            let mut commitment = commitment(ConsensusKind::PoW);
            commitment.domain_id = domain.id;
            commitment.domain_height = 10;
            commitment.parent_domain_block_hash = [7u8; 32];
            commitment.state_root = [11u8; 32];
            commitment.tx_root = [12u8; 32];
            commitment.event_root = [13u8; 32];
            commitment.timestamp_ms = shape[0].2;
            commitment.domain_block_hash = first;
            PoWHeaderChainFinalityAdapter
                .verify_finality(
                    domain,
                    &commitment,
                    &FinalityProof::PoWHeaderChain { headers },
                )
                .unwrap()
        };
        let refused = |shape: &[(u32, u64, u128)], why: &str| {
            let FinalityStatus::Rejected(reason) = mine(&domain, shape) else {
                panic!("{why}: accepted");
            };
            assert!(reason.contains(why), "{why}: {reason}");
        };

        // Exactly the depth, the header count and the work registered.
        let exact = [(4, 10, 100), (4, 11, 100), (4, 12, 101)];
        assert_eq!(mine(&domain, &exact), FinalityStatus::Finalized);
        // Both ends of the difficulty range count: 8 + 32 + 8 is the floor too.
        let ends = [(3, 10, 100), (5, 11, 100), (3, 12, 100)];
        assert_eq!(mine(&domain, &ends), FinalityStatus::Finalized);

        refused(&[(4, 10, 1), (3, 11, 1), (4, 12, 1)], "cumulative work");
        refused(&[(2, 10, 1), (5, 11, 1), (5, 12, 1)], "outside registered");
        refused(&[(6, 10, 1), (4, 11, 1), (4, 12, 1)], "outside registered");
        refused(&[(4, 10, 2), (4, 11, 1), (4, 12, 2)], "move backwards");
        refused(&[(4, 10, 1), (4, 12, 1), (4, 13, 1)], "not contiguous");
        let long = [(4, 10, 1), (4, 11, 1), (4, 12, 1), (4, 13, 1)];
        refused(&long, "maximum is 3");
        assert_eq!(
            mine(&domain, &exact[..2]),
            FinalityStatus::Pending {
                required_depth: 3,
                observed_depth: 2,
            }
        );

        // The registration cannot ask for work a u128 does not hold.
        let mut wide = registered;
        wide.max_difficulty_bits = 121;
        assert!(wide.validate(3).is_err());
    }

    #[test]
    fn poa_finality_enforces_quorum_and_empty_validator_set_rejection() {
        use crate::crypto::primitives::KeyPair;
        let mut domain = default_domain(2, ConsensusKind::PoA, 45262, "poa-authority-quorum", 0);
        let mut commitment = commitment(ConsensusKind::PoA);
        commitment.domain_id = domain.id;
        let adapter = PoAFinalityAdapter::default();

        // Build 4 real ed25519 authorities and sign the commit message.
        let mut kps = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xB0 + i;
            let kp = KeyPair::from_seed(&seed).unwrap();
            authorities.push(crate::core::address::Address::from(kp.public_key_bytes()));
            kps.push(kp);
        }
        // `default_domain` is bridge-enabled with no registered set, which
        // finalizes nothing by design; register the set this test signs with.
        domain.validator_set_hash = poa_authority_set_hash(&domain, &authorities).unwrap();
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let sig = |i: usize| PoAAuthoritySignature {
            authority: authorities[i],
            signature: kps[i].sign(&msg).to_vec(),
        };

        // 2 of 4 signatures -> pending (need ceil(4*2/3)=3).
        assert_eq!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoA {
                        authorities: authorities.clone(),
                        signatures: vec![sig(0), sig(1)],
                    },
                )
                .unwrap(),
            FinalityStatus::Pending {
                required_depth: 3,
                observed_depth: 2,
            }
        );
        // 3 of 4 -> finalized.
        assert_eq!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoA {
                        authorities: authorities.clone(),
                        signatures: vec![sig(0), sig(1), sig(2)],
                    },
                )
                .unwrap(),
            FinalityStatus::Finalized
        );
        // Empty authority set -> rejected.
        assert!(matches!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoA {
                        authorities: vec![],
                        signatures: vec![],
                    },
                )
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    /// One signature copied over and over counts once but would be verified
    /// every time, so a list longer than the authority set is refused before
    /// the first of them is checked. Every quorum of single signatures asks.
    #[test]
    fn a_quorum_padded_with_copies_of_one_signature_is_refused() {
        let fixture = dag_family_fixture(ConsensusKind::PoA, 1, "poa-authority-quorum");
        let commitment = commitment(ConsensusKind::PoA);
        let (domain, authorities) = (&fixture.domain, &fixture.authorities);
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let poa: &dyn DomainFinalityAdapter = &PoAFinalityAdapter::default();
        let ai: &dyn DomainFinalityAdapter = &AiInferenceFinalityAdapter;
        for adapter in [poa, ai] {
            let verdict = |signers: &[usize]| {
                let proof = FinalityProof::PoA {
                    authorities: authorities.clone(),
                    signatures: sigs(&fixture, &msg, signers),
                };
                adapter.verify_finality(domain, &commitment, &proof)
            };
            assert_eq!(verdict(&[0, 1, 2]).unwrap(), FinalityStatus::Finalized);
            let padded = verdict(&[0, 1, 2, 2, 2]).unwrap();
            assert!(matches!(padded, FinalityStatus::Rejected(why) if why.contains("carries 5")));
        }

        let round = 3;
        let parent_anchor = commitment.parent_domain_block_hash;
        let (chain, id) = (domain.domain_chain_id, domain.id);
        let block = commitment.domain_block_hash;
        let anchor = dag_anchor_hash(chain, id, round, parent_anchor, block);
        let msg = dag_commit_signing_message(chain, id, round, anchor, parent_anchor, &commitment);
        let proof = FinalityProof::Dag {
            round,
            anchor,
            parent_anchor,
            authorities: authorities.clone(),
            signatures: sigs(&fixture, &msg, &[0, 1, 2, 2, 2]),
        };
        let padded = DagFinalityAdapter.verify_finality(domain, &commitment, &proof);
        assert!(
            matches!(padded.unwrap(), FinalityStatus::Rejected(why) if why.contains("carries 5"))
        );
    }

    /// The `PoA` attestation preimage is `(chain_id, domain, height, hash)`, not
    /// `(domain, height, hash)`. Domain ids are small integers handed out by
    /// permissionless registration, so two networks can each have a domain 7;
    /// without the chain id the same triple would produce the same message on
    /// both, and a quorum collected on a testnet domain would finalize the
    /// mainnet domain of the same id. The test signs for one network and
    /// verifies on another with every other field identical.
    #[test]
    fn a_poa_quorum_collected_on_one_chain_does_not_finalize_on_another() {
        use crate::crypto::primitives::KeyPair;
        let mut domain = default_domain(7, ConsensusKind::PoA, 45262, "poa-authority-quorum", 0);
        let mut commitment = commitment(ConsensusKind::PoA);
        commitment.domain_id = domain.id;
        let adapter = PoAFinalityAdapter::default();

        let mut kps = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..3u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xC0 + i;
            let kp = KeyPair::from_seed(&seed).unwrap();
            authorities.push(crate::core::address::Address::from(kp.public_key_bytes()));
            kps.push(kp);
        }
        domain.validator_set_hash = poa_authority_set_hash(&domain, &authorities).unwrap();
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let proof = FinalityProof::PoA {
            authorities: authorities.clone(),
            signatures: authorities
                .iter()
                .enumerate()
                .map(|(i, authority)| PoAAuthoritySignature {
                    authority: *authority,
                    signature: kps[i].sign(&msg).to_vec(),
                })
                .collect(),
        };
        assert_eq!(
            adapter
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Finalized
        );

        // Same domain id, height and block hash, different network.
        let mut elsewhere = domain;
        elsewhere.domain_chain_id = 45260;
        assert!(matches!(
            adapter
                .verify_finality(&elsewhere, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    /// A `PoA` attestation covers the nonce writes the commitment carries.
    ///
    /// The settlement door applies `state_updates` to accounts on this chain
    /// once a commitment advances, and the `PoA` digest used to attest only
    /// `(chain, domain, height, hash)`. A relayer could therefore take an
    /// honestly signed commitment and append writes of its choosing; the
    /// signatures still verified and the writes landed. Here the same signature
    /// is checked against a commitment whose map grew, and must fail.
    #[test]
    fn a_poa_attestation_covers_the_commitments_nonce_writes() {
        use crate::crypto::primitives::KeyPair;
        let mut domain = default_domain(9, ConsensusKind::PoA, 45262, "poa-authority-quorum", 0);
        let mut commitment = commitment(ConsensusKind::PoA);
        commitment.domain_id = domain.id;
        let adapter = PoAFinalityAdapter::default();

        let mut kps = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..3u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xD0 + i;
            let kp = KeyPair::from_seed(&seed).unwrap();
            authorities.push(crate::core::address::Address::from(kp.public_key_bytes()));
            kps.push(kp);
        }
        domain.validator_set_hash = poa_authority_set_hash(&domain, &authorities).unwrap();
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let proof = FinalityProof::PoA {
            authorities: authorities.clone(),
            signatures: authorities
                .iter()
                .enumerate()
                .map(|(i, authority)| PoAAuthoritySignature {
                    authority: *authority,
                    signature: kps[i].sign(&msg).to_vec(),
                })
                .collect(),
        };
        assert_eq!(
            adapter
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Finalized
        );

        // The same signed commitment with one nonce write added.
        let mut grown = commitment;
        grown
            .state_updates
            .insert(crate::core::address::Address::from([0x5C; 32]), 1);
        assert!(matches!(
            adapter.verify_finality(&domain, &grown, &proof).unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    /// A quorum's signatures cover the roots the commitment claims. Without
    /// them a genuine set of signatures captured over one commitment could be
    /// replayed under a commitment whose `state_root` (and tx/event roots)
    /// were swapped, and the fabricated external root would be anchored with
    /// real signatures; finality proofs bind canonical roots deterministically.
    #[test]
    fn poa_signatures_do_not_replay_under_swapped_roots() {
        use crate::crypto::primitives::KeyPair;
        let mut domain = default_domain(2, ConsensusKind::PoA, 45262, "poa-authority-quorum", 0);
        let honest = commitment(ConsensusKind::PoA);
        let mut forged = honest.clone();
        forged.domain_id = domain.id;
        let mut commitment = honest;
        commitment.domain_id = domain.id;

        let mut kps = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xC0 + i;
            let kp = KeyPair::from_seed(&seed).unwrap();
            authorities.push(crate::core::address::Address::from(kp.public_key_bytes()));
            kps.push(kp);
        }
        domain.validator_set_hash = poa_authority_set_hash(&domain, &authorities).unwrap();
        let adapter = PoAFinalityAdapter::default();

        // The quorum signed THIS commitment, roots included.
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let signatures: Vec<_> = kps
            .iter()
            .zip(authorities.iter())
            .map(|(kp, authority)| PoAAuthoritySignature {
                authority: *authority,
                signature: kp.sign(&msg).to_vec(),
            })
            .collect();

        assert_eq!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoA {
                        authorities: authorities.clone(),
                        signatures: signatures.clone(),
                    },
                )
                .unwrap(),
            FinalityStatus::Finalized,
            "the commitment the quorum signed finalizes"
        );

        let proof = FinalityProof::PoA {
            authorities: authorities.clone(),
            signatures: signatures.clone(),
        };
        let mut altered_parent = commitment.clone();
        altered_parent.parent_domain_block_hash = [0xAB; 32];
        assert!(matches!(
            adapter
                .verify_finality(&domain, &altered_parent, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
        let mut altered_sequence = commitment.clone();
        altered_sequence.sequence = commitment.sequence.saturating_add(1);
        assert!(matches!(
            adapter
                .verify_finality(&domain, &altered_sequence, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
        let mut altered_timestamp = commitment.clone();
        altered_timestamp.timestamp_ms = commitment.timestamp_ms.saturating_add(1);
        assert!(matches!(
            adapter
                .verify_finality(&domain, &altered_timestamp, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
        let mut altered_producer = commitment.clone();
        altered_producer.producer = Some(crate::core::address::Address::from([0xCD; 32]));
        assert!(matches!(
            adapter
                .verify_finality(&domain, &altered_producer, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
        let mut altered_writes = commitment;
        altered_writes
            .state_updates
            .insert(crate::core::address::Address::from([0xCF; 32]), 1);
        assert!(matches!(
            adapter
                .verify_finality(&domain, &altered_writes, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));

        // Same height, same block hash, different claimed roots: the very
        // signatures that proved the honest commitment must not open this one.
        forged.state_root = [0xEE; 32];
        assert!(
            matches!(
                adapter
                    .verify_finality(
                        &domain,
                        &forged,
                        &FinalityProof::PoA {
                            authorities,
                            signatures,
                        },
                    )
                    .unwrap(),
                FinalityStatus::Rejected(_)
            ),
            "a replay under swapped roots must be refused"
        );
    }

    /// The snapshot's `set_hash` arrives inside the proof, and the two checks
    /// that bind it to the registered validator set used to sit inside
    /// `if let Ok(decoded) = hex::decode(..) { if decoded.len() == 32 { .. } }`
    /// with no else. A set hash that does not parse therefore skipped both
    /// bindings silently, and `FinalityCertificate::verify` only compares the
    /// two strings to each other - it never re-derives one from the snapshot's
    /// validators - so a proof could name its own validator set. A set hash
    /// that cannot be checked is a refusal, not a step to fall through.
    #[test]
    fn pos_finality_refuses_a_set_hash_it_cannot_decode() {
        // Bridge off: a bridge-enabled domain with no registered set is
        // refused before the proof is read at all (see
        // `reject_unregistered_set_for_bridge`). The decode refusal has to
        // hold on its own, on a domain that gate does not cover.
        let mut domain = default_domain(3, ConsensusKind::PoS, 45262, "pos-qc-finality", 0);
        domain.bridge_enabled = false;
        let mut commitment = commitment(ConsensusKind::PoS);
        commitment.domain_id = domain.id;
        let adapter = PoSFinalityAdapter;

        for unparsable in ["", "zz", "abcd", &"ab".repeat(31)] {
            let mut snapshot = ValidatorSetSnapshot::new(0, vec![]);
            snapshot.set_hash = unparsable.to_string();
            let cert = FinalityCert {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 0,
                checkpoint_height: commitment.domain_height,
                checkpoint_hash: hex::encode(commitment.domain_block_hash),
                agg_sig_bls: vec![],
                bitmap: vec![],
                set_hash: snapshot.set_hash.clone(),
                seat_table_version: 0,
            };
            let err = adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoS {
                        cert,
                        validator_snapshot: snapshot,
                    },
                )
                .expect_err("a set hash that cannot be decoded must not reach the cert");
            assert!(
                err.0.contains("set hash"),
                "set hash {unparsable:?} is not 32 bytes of hex; it has to be refused as such, \
                 but the proof fell through to: {}",
                err.0
            );
        }
    }

    /// The BFT adapter had the fall-through the `PoS` test above closes for
    /// `PoS`: an undecodable snapshot set hash skipped both validator-set
    /// bindings and went straight to `cert.verify`, which only compares two
    /// relayer-supplied strings. With a non-empty snapshot the proof names
    /// its own validator set. It has to be refused before the certificate.
    #[test]
    fn bft_finality_refuses_a_set_hash_it_cannot_decode() {
        // Bridge off, for the same reason as the PoS twin above.
        let mut domain = default_domain(3, ConsensusKind::Bft, 45262, "bft-finality", 0);
        domain.bridge_enabled = false;
        let mut commitment = commitment(ConsensusKind::Bft);
        commitment.domain_id = domain.id;
        let adapter = BftFinalityAdapter::default();

        for unparsable in ["", "zz", "abcd", &"ab".repeat(31)] {
            let mut snapshot = ValidatorSetSnapshot::new(0, vec![]);
            snapshot.validators = vec![crate::chain::finality::ValidatorEntry {
                address: crate::core::address::Address::from([9u8; 32]),
                stake: 1,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: Vec::new(),
            }];
            snapshot.set_hash = unparsable.to_string();
            let cert = FinalityCert {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 0,
                checkpoint_height: commitment.domain_height,
                checkpoint_hash: hex::encode(commitment.domain_block_hash),
                agg_sig_bls: vec![],
                bitmap: vec![],
                set_hash: snapshot.set_hash.clone(),
                seat_table_version: 0,
            };
            let err = adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::Bft {
                        round: 0,
                        commit_hash: commitment.domain_block_hash,
                        cert,
                        validator_snapshot: snapshot,
                    },
                )
                .expect_err("a set hash that cannot be decoded must not reach the cert");
            assert!(
                err.0.contains("set hash"),
                "set hash {unparsable:?} is not 32 bytes of hex; it has to be refused as such, \
                 but the proof fell through to: {}",
                err.0
            );
        }
    }

    /// The certificate signs its own chain id (`FinalityCert::signing_message`)
    /// and nothing compared it with the domain being advanced, so two domains
    /// that register one validator set shared a certificate: a relayer could
    /// move this domain's committed tip to a height and hash its own
    /// validators never finalized.
    #[test]
    fn pos_finality_refuses_a_certificate_for_another_chain_id() {
        let mut domain = default_domain(3, ConsensusKind::PoS, 45262, "pos-qc-finality", 0);
        domain.bridge_enabled = false;
        let mut other_chain = domain.clone();
        other_chain.domain_chain_id = 77;
        let mut commitment = commitment(ConsensusKind::PoS);
        commitment.domain_id = other_chain.id;
        let snapshot = ValidatorSetSnapshot::new(0, vec![]);
        let cert = FinalityCert {
            // The id the other chain signs under, with this chain's set.
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash: hex::encode(commitment.domain_block_hash),
            agg_sig_bls: vec![],
            bitmap: vec![],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        let status = PoSFinalityAdapter
            .verify_finality(
                &other_chain,
                &commitment,
                &FinalityProof::PoS {
                    cert: cert.clone(),
                    validator_snapshot: snapshot.clone(),
                },
            )
            .expect("a foreign chain id is a refusal, not an error");
        match status {
            FinalityStatus::Rejected(reason) => {
                assert!(reason.contains("chain id"), "{reason}");
            }
            _ => panic!("a certificate signed under another chain id was not refused"),
        }

        // The same certificate under the domain's own id is not refused for
        // its id: the gate compares the values instead of rejecting either.
        let status = PoSFinalityAdapter.verify_finality(
            &domain,
            &commitment,
            &FinalityProof::PoS {
                cert,
                validator_snapshot: snapshot,
            },
        );
        assert!(
            !matches!(&status, Ok(FinalityStatus::Rejected(reason)) if reason.contains("chain id")),
            "the chain id gate must accept the domain's own id: {status:?}"
        );
    }

    /// The BFT twin: same gate, after the empty-set and commit-hash bindings.
    #[test]
    fn bft_finality_refuses_a_certificate_for_another_chain_id() {
        let mut domain = default_domain(3, ConsensusKind::Bft, 45262, "bft-finality", 0);
        domain.bridge_enabled = false;
        let mut other_chain = domain.clone();
        other_chain.domain_chain_id = 77;
        let mut commitment = commitment(ConsensusKind::Bft);
        commitment.domain_id = other_chain.id;
        let mut snapshot = ValidatorSetSnapshot::new(0, vec![]);
        snapshot.validators = vec![crate::chain::finality::ValidatorEntry {
            address: crate::core::address::Address::from([9u8; 32]),
            stake: 1,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: Vec::new(),
        }];
        let cert = FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash: hex::encode(commitment.domain_block_hash),
            agg_sig_bls: vec![],
            bitmap: vec![],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        let status = BftFinalityAdapter::default()
            .verify_finality(
                &other_chain,
                &commitment,
                &FinalityProof::Bft {
                    round: 0,
                    commit_hash: commitment.domain_block_hash,
                    cert: cert.clone(),
                    validator_snapshot: snapshot.clone(),
                },
            )
            .expect("a foreign chain id is a refusal, not an error");
        match status {
            FinalityStatus::Rejected(reason) => {
                assert!(reason.contains("chain id"), "{reason}");
            }
            _ => panic!("a certificate signed under another chain id was not refused"),
        }
        let status = BftFinalityAdapter::default().verify_finality(
            &domain,
            &commitment,
            &FinalityProof::Bft {
                round: 0,
                commit_hash: commitment.domain_block_hash,
                cert,
                validator_snapshot: snapshot,
            },
        );
        assert!(
            !matches!(&status, Ok(FinalityStatus::Rejected(reason)) if reason.contains("chain id")),
            "the chain id gate must accept the domain's own id: {status:?}"
        );
    }

    #[test]
    fn pos_finality_rejects_mismatched_height_or_hash_before_signature_work() {
        let domain = default_domain(3, ConsensusKind::PoS, 45262, "pos-qc-finality", 0);
        let mut commitment = commitment(ConsensusKind::PoS);
        commitment.domain_id = domain.id;
        let adapter = PoSFinalityAdapter;
        let snapshot = ValidatorSetSnapshot::new(0, vec![]);

        let wrong_height = FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 9,
            checkpoint_hash: hex::encode(commitment.domain_block_hash),
            agg_sig_bls: vec![],
            bitmap: vec![],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        assert!(matches!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoS {
                        cert: wrong_height,
                        validator_snapshot: snapshot.clone(),
                    },
                )
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));

        let wrong_hash = FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash: "ff".repeat(32),
            agg_sig_bls: vec![],
            bitmap: vec![],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        assert!(matches!(
            adapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoS {
                        cert: wrong_hash,
                        validator_snapshot: snapshot,
                    },
                )
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    fn snapshot_with_pq_keys(bound: &[bool]) -> ValidatorSetSnapshot {
        use crate::chain::finality::ValidatorEntry;
        let validators = bound
            .iter()
            .enumerate()
            .map(|(i, has_pq)| ValidatorEntry {
                address: crate::core::address::Address::from([i as u8 + 1; 32]),
                stake: 100,
                bls_public_key: vec![i as u8 + 1; 96],
                pop_signature: Vec::new(),
                lane_key: if *has_pq {
                    crate::consensus::ldf::sig::LaneKey::Budl {
                        row: crate::consensus::ldf::sig::BudlRow::L5W8,
                        param: [i as u8 + 1; 16],
                        root: [i as u8 + 1; 32],
                        window: 1,
                        era_start: 0,
                    }
                    .to_bytes()
                } else {
                    Vec::new()
                },
            })
            .collect();
        ValidatorSetSnapshot::new(0, validators)
    }

    fn cert_with_bitmap(snapshot: &ValidatorSetSnapshot, bitmap: Vec<u8>) -> FinalityCert {
        FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: hex::encode([1u8; 32]),
            agg_sig_bls: vec![],
            bitmap,
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        }
    }

    /// The native `PoS` and BFT adapters name BLS12-381 and the scheme of the
    /// signers' lane A keys. That one is named only when every signer's entry
    /// binds a lane A key; a signer without one leaves BLS as the only fact.
    #[test]
    fn native_certificates_report_bls_and_the_lane_a_scheme() {
        use crate::crypto::facts::{CryptoFacts, ObservedScheme, QuantumClass};
        let bls = ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG);
        let lane = ObservedScheme::Scheme(SchemeId::BUDL2_L5_W8);

        let bound = snapshot_with_pq_keys(&[true, true, true]);
        let cert = cert_with_bitmap(&bound, vec![0b0000_0111]);
        let pos = FinalityProof::PoS {
            cert: cert.clone(),
            validator_snapshot: bound.clone(),
        };
        let bft = FinalityProof::Bft {
            round: 0,
            commit_hash: [1u8; 32],
            cert,
            validator_snapshot: bound,
        };
        let mut facts = CryptoFacts::new();
        PoSFinalityAdapter.observe_finalized(&FinalityStatus::Finalized, &pos, &mut facts);
        assert_eq!(facts.count(bls), 1);
        assert_eq!(facts.count(lane), 1);
        assert_eq!(facts.quantum_class(), Some(QuantumClass::Classical));

        let mut facts = CryptoFacts::new();
        BftFinalityAdapter::default().observe_finalized(
            &FinalityStatus::Finalized,
            &bft,
            &mut facts,
        );
        assert_eq!(facts.count(bls), 1);
        assert_eq!(facts.count(lane), 1);

        let mut facts = CryptoFacts::new();
        PoSFinalityAdapter.observe_finalized(&FinalityStatus::Finalized, &bft, &mut facts);
        assert!(facts.is_empty(), "an adapter reads only its own proof kind");

        // One signer with no PQ key: BLS only.
        let partial = snapshot_with_pq_keys(&[true, false, true]);
        let cert = cert_with_bitmap(&partial, vec![0b0000_0111]);
        let mut facts = CryptoFacts::new();
        PoSFinalityAdapter.observe_finalized(
            &FinalityStatus::Finalized,
            &FinalityProof::PoS {
                cert,
                validator_snapshot: partial.clone(),
            },
            &mut facts,
        );
        assert_eq!(facts.count(bls), 1);
        assert_eq!(facts.count(lane), 0);

        // A validator outside the bitmap does not count against the binding.
        let cert = cert_with_bitmap(&partial, vec![0b0000_0101]);
        let mut facts = CryptoFacts::new();
        PoSFinalityAdapter.observe_finalized(
            &FinalityStatus::Finalized,
            &FinalityProof::PoS {
                cert,
                validator_snapshot: partial,
            },
            &mut facts,
        );
        assert_eq!(facts.count(lane), 1);
    }

    /// A quorum that only a disabled curve signed finalizes nothing, whatever
    /// adapter reads it. The attestation and DAG families asked the scheme
    /// registry; `PoS`, BFT and `PoA` did not.
    #[test]
    fn a_quorum_signed_with_a_disabled_curve_finalizes_nothing() {
        use crate::crypto::scheme::{SchemeStatus, TransitionSource};
        let open = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let mut closed = open.clone();
        for scheme in [SchemeId::ED25519, SchemeId::BLS12381_MINSIG] {
            for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
                closed
                    .transition_scheme(scheme, to, TransitionSource::CanaryAlarm)
                    .expect("one rung forward");
            }
        }
        let snapshot = snapshot_with_pq_keys(&[true, true, true]);
        let cert = cert_with_bitmap(&snapshot, vec![0b0000_0111]);
        let pos = FinalityProof::PoS {
            cert: cert.clone(),
            validator_snapshot: snapshot.clone(),
        };
        let bft = FinalityProof::Bft {
            round: 0,
            commit_hash: [1u8; 32],
            cert,
            validator_snapshot: snapshot,
        };
        let poa = FinalityProof::PoA {
            authorities: vec![crate::core::address::Address([1; 32])],
            signatures: vec![PoAAuthoritySignature {
                authority: crate::core::address::Address([1; 32]),
                signature: vec![0; 64],
            }],
        };
        let poa_adapter = PoAFinalityAdapter::default();
        let bft_adapter = BftFinalityAdapter::default();
        let cases: [(&dyn DomainFinalityAdapter, ConsensusKind, &FinalityProof); 6] = [
            (&PoSFinalityAdapter, ConsensusKind::PoS, &pos),
            (&bft_adapter, ConsensusKind::Bft, &bft),
            (&poa_adapter, ConsensusKind::PoA, &poa),
            (
                &AiInferenceFinalityAdapter,
                ConsensusKind::AiInference,
                &pos,
            ),
            (
                &AiInferenceFinalityAdapter,
                ConsensusKind::AiInference,
                &bft,
            ),
            (
                &AiInferenceFinalityAdapter,
                ConsensusKind::AiInference,
                &poa,
            ),
        ];
        for (adapter, kind, proof) in cases {
            let domain = default_domain(3, kind, 45262, adapter.adapter_name(), 0);
            let mut commitment = commitment(domain.kind.clone());
            commitment.domain_id = domain.id;
            let retired = |registry| {
                matches!(
                    adapter.verify_finality_in(registry, &domain, &commitment, proof),
                    Ok(FinalityStatus::Rejected(reason)) if reason.contains("retired by registry")
                )
            };
            assert!(!retired(&open), "{} while open", adapter.adapter_name());
            assert!(retired(&closed), "{} once closed", adapter.adapter_name());
        }
    }

    /// A refused or pending proof reports nothing: a fact is a check that
    /// passed.
    #[test]
    fn a_refused_proof_observes_nothing() {
        use crate::crypto::facts::CryptoFacts;
        let domain = default_domain(3, ConsensusKind::PoS, 45262, "pos-qc-finality", 0);
        let mut commitment = commitment(ConsensusKind::PoS);
        commitment.domain_id = domain.id;
        let snapshot = snapshot_with_pq_keys(&[true]);
        let mut cert = cert_with_bitmap(&snapshot, vec![1]);
        cert.checkpoint_height = 9;
        let mut facts = CryptoFacts::new();
        let status = PoSFinalityAdapter
            .verify_finality_observed_in(
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
                &domain,
                &commitment,
                &FinalityProof::PoS {
                    cert,
                    validator_snapshot: snapshot,
                },
                &mut facts,
            )
            .unwrap();
        assert!(matches!(status, FinalityStatus::Rejected(_)));
        assert!(facts.is_empty());
    }

    /// the ZK adapter shows a hash assumption, and the `PoA` adapter the
    /// Ed25519 signatures it verifies today.
    #[test]
    fn zk_and_poa_adapters_report_their_assumptions() {
        use crate::crypto::facts::{AssumptionClass, CryptoFacts, ObservedScheme, QuantumClass};
        let mut facts = CryptoFacts::new();
        let zk = FinalityProof::Zk {
            domain_id: 4,
            target_height: 1,
            final_state_root: [0u8; 32],
        };
        ZkFinalityAdapter.observe_finalized(&FinalityStatus::Finalized, &zk, &mut facts);
        assert_eq!(facts.count(ObservedScheme::Proof(AssumptionClass::Hash)), 1);
        assert_eq!(facts.quantum_class(), Some(QuantumClass::Hash));

        let mut facts = CryptoFacts::new();
        let poa = FinalityProof::PoA {
            authorities: Vec::new(),
            signatures: Vec::new(),
        };
        let adapter = PoAFinalityAdapter::default();
        adapter.observe_finalized(&FinalityStatus::Finalized, &poa, &mut facts);
        assert_eq!(facts.count(ObservedScheme::Scheme(SchemeId::ED25519)), 1);
        adapter.observe_finalized(
            &FinalityStatus::Pending {
                required_depth: 3,
                observed_depth: 2,
            },
            &poa,
            &mut facts,
        );
        assert_eq!(
            facts.count(ObservedScheme::Scheme(SchemeId::ED25519)),
            1,
            "a pending proof adds nothing"
        );
    }

    /// The two certificate branches of the attestation-quorum check carry
    /// The same silent fall-through as
    /// `pos_finality_refuses_a_set_hash_it_cannot_decode`: the checks that bind
    /// The proof's validator set to the registered one sit inside a
    /// `hex::decode(..).len() == 32` guard with no else, and the string arrives
    /// Inside the proof.
    #[test]
    fn attestation_quorum_refuses_a_set_hash_it_cannot_decode() {
        use crate::chain::finality::ValidatorEntry;
        use crate::crypto::primitives::KeyPair;

        let adapter = AiInferenceFinalityAdapter;
        // Bridge off, for the same reason as the PoS twin above.
        let mut domain = default_domain(
            5,
            ConsensusKind::AiInference,
            45262,
            crate::domain::types::AI_INFERENCE_ADAPTER,
            0,
        );
        domain.bridge_enabled = false;
        let mut commitment = commitment(ConsensusKind::AiInference);
        commitment.domain_id = 5;

        let kp = KeyPair::generate().unwrap();
        let mut snapshot = ValidatorSetSnapshot::new(
            0,
            vec![ValidatorEntry {
                address: crate::core::address::Address::from(kp.public_key_bytes()),
                stake: 1,
                bls_public_key: vec![],
                pop_signature: vec![],
                lane_key: vec![],
            }],
        );
        // Not hex, so not 32 bytes of it: the old guard skipped every binding
        // That depends on it.
        snapshot.set_hash = "zz".to_string();
        let cert_for = |checkpoint_hash: String| FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 0,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash,
            agg_sig_bls: vec![],
            bitmap: vec![0b1],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };

        let err = adapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::PoS {
                    cert: cert_for(hex::encode(commitment.domain_block_hash)),
                    validator_snapshot: snapshot.clone(),
                },
            )
            .expect_err("attestation quorum PoS must not fall through an undecodable set hash");
        assert!(
            err.0.contains("set hash"),
            "attestation quorum PoS branch fell through to: {}",
            err.0
        );

        let err = adapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::Bft {
                    round: 0,
                    commit_hash: commitment.domain_block_hash,
                    cert: cert_for(hex::encode(commitment.domain_block_hash)),
                    validator_snapshot: snapshot,
                },
            )
            .expect_err("attestation quorum BFT must not fall through an undecodable set hash");
        assert!(
            err.0.contains("set hash"),
            "attestation quorum BFT branch fell through to: {}",
            err.0
        );
    }

    #[test]
    fn attestation_quorum_finality_enforces_cryptographic_signatures_and_quorum() {
        use crate::crypto::primitives::KeyPair;
        let adapter = AiInferenceFinalityAdapter;
        let mut domain = default_domain(
            5,
            crate::domain::ConsensusKind::AiInference,
            45262,
            crate::domain::types::AI_INFERENCE_ADAPTER,
            0,
        );
        let mut commitment = commitment(crate::domain::ConsensusKind::AiInference);
        commitment.domain_id = 5;

        assert!(matches!(
            adapter
                .verify_finality(&domain, &commitment, &FinalityProof::Raw(vec![1, 2, 3]))
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));

        let kp = KeyPair::generate().unwrap();
        let auth_addr = crate::core::address::Address::from(kp.public_key_bytes());
        // Register the attesting set: a bridge-enabled domain with no set
        // would refuse before the signature is even looked at.
        domain.validator_set_hash = poa_authority_set_hash(&domain, &[auth_addr]).unwrap();
        let fake_proof = FinalityProof::PoA {
            authorities: vec![auth_addr],
            signatures: vec![PoAAuthoritySignature {
                authority: auth_addr,
                signature: vec![0u8; 64],
            }],
        };
        assert!(matches!(
            adapter
                .verify_finality(&domain, &commitment, &fake_proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));

        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let real_sig = kp.sign(&msg);
        let real_proof = FinalityProof::PoA {
            authorities: vec![auth_addr],
            signatures: vec![PoAAuthoritySignature {
                authority: auth_addr,
                signature: real_sig.to_vec(),
            }],
        };
        assert_eq!(
            adapter
                .verify_finality(&domain, &commitment, &real_proof)
                .unwrap(),
            FinalityStatus::Finalized
        );
    }

    fn genesis_schemes() -> crate::crypto::scheme::SchemeStatusRegistry {
        crate::crypto::scheme::SchemeStatusRegistry::genesis()
    }

    /// Three validators with lane keys, a certificate whose bitmap names the
    /// first two, and their signers.
    fn pq_quorum_fixture() -> (
        FinalityCert,
        ValidatorSetSnapshot,
        Vec<crate::consensus::ldf::sig::LaneSigner>,
    ) {
        use crate::chain::finality::ValidatorEntry;
        let mut validators = Vec::new();
        let mut keys = Vec::new();
        for i in 0..3u8 {
            let key = crate::consensus::ldf::sig::LaneSigner::budl_test([i + 1; 32], 1)
                .expect("a test lane key");
            validators.push(ValidatorEntry {
                address: crate::core::address::Address::from([i + 1; 32]),
                stake: 1_000,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: key.key().to_bytes(),
            });
            keys.push(key);
        }
        let snapshot = ValidatorSetSnapshot::new(4, validators);
        let cert = FinalityCert {
            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
            epoch: 4,
            checkpoint_height: 6,
            checkpoint_hash: hex::encode([9u8; 32]),
            agg_sig_bls: vec![],
            bitmap: vec![0b011],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        (cert, snapshot, keys)
    }

    fn lanes_signed_by(
        cert: &FinalityCert,
        snapshot: &ValidatorSetSnapshot,
        keys: &mut [crate::consensus::ldf::sig::LaneSigner],
        signers: &[usize],
    ) -> Vec<crate::consensus::ldf::certificate::LaneAttestation> {
        let message = domain_lane_message(cert);
        signers
            .iter()
            .map(|&i| crate::consensus::ldf::certificate::LaneAttestation {
                member: snapshot.validators[i].address.0,
                signature: keys[i]
                    .sign(cert.checkpoint_height, &message)
                    .expect("signs"),
            })
            .collect()
    }

    #[test]
    fn lane_signatures_of_every_bls_signer_complete_the_quorum() {
        let (cert, snapshot, mut keys) = pq_quorum_fixture();
        let lanes = lanes_signed_by(&cert, &snapshot, &mut keys, &[0, 1]);
        assert_eq!(
            verify_lane_quorum(&genesis_schemes(), &cert, &snapshot, &lanes),
            Ok(())
        );
        let mut twice = lanes.clone();
        twice.push(lanes[0].clone());
        assert!(verify_lane_quorum(&genesis_schemes(), &cert, &snapshot, &twice).is_err());
    }

    #[test]
    fn a_domain_lane_key_whose_window_covers_two_blocks_is_refused() {
        // Two consecutive domain heights fall into one window and so on one
        // leaf: the key would sign both blocks with one one-time key.
        let (mut cert, snapshot, _) = pq_quorum_fixture();
        let mut validators = snapshot.validators;
        let mut keys: Vec<_> = (0..3u8)
            .map(|i| {
                crate::consensus::ldf::sig::LaneSigner::budl_test([i + 1; 32], 2)
                    .expect("a test lane key")
            })
            .collect();
        for (validator, key) in validators.iter_mut().zip(&keys) {
            validator.lane_key = key.key().to_bytes();
        }
        assert_eq!(keys[0].key().chain_epoch(6), keys[0].key().chain_epoch(7));
        let snapshot = ValidatorSetSnapshot::new(4, validators);
        cert.set_hash = snapshot.set_hash.clone();
        let lanes = lanes_signed_by(&cert, &snapshot, &mut keys, &[0, 1]);
        let refusal = verify_lane_quorum(&genesis_schemes(), &cert, &snapshot, &lanes)
            .expect_err("a two-block window is refused");
        assert!(refusal.contains("one domain block per leaf"), "{refusal}");
    }

    #[test]
    fn a_domain_lane_key_of_a_disabled_scheme_is_refused() {
        use crate::crypto::scheme::{SchemeId, SchemeStatus, TransitionSource};
        let (cert, snapshot, mut keys) = pq_quorum_fixture();
        let lanes = lanes_signed_by(&cert, &snapshot, &mut keys, &[0, 1]);
        let mut registry = genesis_schemes();
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            registry
                .transition_scheme(SchemeId::BUDL2_TEST, to, TransitionSource::CanaryAlarm)
                .expect("one rung forward");
        }
        assert!(verify_lane_quorum(&registry, &cert, &snapshot, &lanes).is_err());
    }

    #[test]
    fn lane_signatures_missing_a_bls_signer_are_refused() {
        let (cert, snapshot, mut keys) = pq_quorum_fixture();
        let lanes = lanes_signed_by(&cert, &snapshot, &mut keys, &[0]);
        assert!(verify_lane_quorum(&genesis_schemes(), &cert, &snapshot, &lanes).is_err());
        let (cert, snapshot, mut keys) = pq_quorum_fixture();
        let lanes = lanes_signed_by(&cert, &snapshot, &mut keys, &[0, 2]);
        assert!(verify_lane_quorum(&genesis_schemes(), &cert, &snapshot, &lanes).is_err());
    }

    #[test]
    fn lane_signatures_over_another_checkpoint_are_refused() {
        let (cert, snapshot, mut keys) = pq_quorum_fixture();
        let mut other = cert.clone();
        other.checkpoint_hash = hex::encode([8u8; 32]);
        let lanes = lanes_signed_by(&other, &snapshot, &mut keys, &[0, 1]);
        assert!(verify_lane_quorum(&genesis_schemes(), &cert, &snapshot, &lanes).is_err());
    }

    /// A zero quorum denominator is a configuration error, and it used to
    /// reach `div_ceil(0)` and panic inside the finality path. It now fails
    /// closed: every authority is required, and nothing panics.
    #[test]
    fn a_poa_adapter_with_a_zero_denominator_requires_every_authority() {
        let broken = PoAFinalityAdapter {
            quorum_numerator: 2,
            quorum_denominator: 0,
        };
        for count in [0usize, 1, 3, 7] {
            assert_eq!(broken.required_signatures(count), count);
        }
        let wide = PoAFinalityAdapter {
            quorum_numerator: u64::MAX,
            quorum_denominator: 3,
        };
        assert!(wide.required_signatures(usize::MAX) >= usize::MAX / 3);
        let honest = PoAFinalityAdapter::default();
        assert_eq!(honest.required_signatures(4), 3);
        assert_eq!(honest.required_signatures(0), 0);
    }

    #[test]
    fn only_the_bls_only_quorum_variants_are_classical_only() {
        let (cert, snapshot, mut keys) = pq_quorum_fixture();
        let lanes = lanes_signed_by(&cert, &snapshot, &mut keys, &[0, 1]);
        assert!(FinalityProof::PoS {
            cert: cert.clone(),
            validator_snapshot: snapshot.clone(),
        }
        .is_classical_only_quorum());
        assert!(!FinalityProof::PoSPq {
            cert,
            validator_snapshot: snapshot,
            lanes,
        }
        .is_classical_only_quorum());
    }

    #[test]
    fn dag_poh_pospace_adapters_reject_raw_bytes_proof() {
        let mut dag_domain = crate::domain::default_domain(
            701,
            crate::domain::ConsensusKind::Dag,
            70_101,
            "dag-tip-vote-v1",
            1,
        );
        dag_domain.validator_set_hash = [0x11; 32];
        let dag_comm = DomainCommitment {
            domain_id: 701,
            consensus_kind: crate::domain::ConsensusKind::Dag,
            domain_height: 2,
            domain_block_hash: [0x22; 32],
            parent_domain_block_hash: [0x11; 32],
            state_root: [0x33; 32],
            tx_root: [0x44; 32],
            event_root: [0x55; 32],
            finality_proof_hash: [0x66; 32],
            validator_set_hash: [0x11; 32],
            timestamp_ms: 1_700_000_000_000,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        let raw_proof = FinalityProof::Raw(vec![0xAA; 64]);
        let dag_status = DagFinalityAdapter
            .verify_finality(&dag_domain, &dag_comm, &raw_proof)
            .expect("returns Rejected status");
        assert!(matches!(dag_status, FinalityStatus::Rejected(_)));

        let mut poh_domain = crate::domain::default_domain(
            702,
            crate::domain::ConsensusKind::Poh,
            70_102,
            "poh-hash-chain-v1",
            1,
        );
        poh_domain.validator_set_hash = [0x11; 32];
        let mut poh_comm = dag_comm.clone();
        poh_comm.domain_id = 702;
        poh_comm.consensus_kind = crate::domain::ConsensusKind::Poh;
        let poh_status = PohFinalityAdapter
            .verify_finality(&poh_domain, &poh_comm, &raw_proof)
            .expect("returns Rejected status");
        assert!(matches!(poh_status, FinalityStatus::Rejected(_)));

        let mut pospace_domain = crate::domain::default_domain(
            703,
            crate::domain::ConsensusKind::Pospace,
            70_103,
            "pospace-plot-v1",
            1,
        );
        pospace_domain.validator_set_hash = [0x11; 32];
        let mut pospace_comm = dag_comm;
        pospace_comm.domain_id = 703;
        pospace_comm.consensus_kind = crate::domain::ConsensusKind::Pospace;
        let pospace_status = PospaceFinalityAdapter
            .verify_finality(&pospace_domain, &pospace_comm, &raw_proof)
            .expect("returns Rejected status");
        assert!(matches!(pospace_status, FinalityStatus::Rejected(_)));
    }

    // -----------------------------------------------------------------------
    // DAG-family finality: DAG anchors, PoH ladders, PoSpace qualities.
    //
    // The three adapters that shipped with this family finalized on the *size*
    // of an opaque `FinalityProof::Raw` payload (>= 2 votes, >= 1 tick,
    // >= 32 bytes). Nothing was verified: any 32-byte blob finalized any
    // commitment of a PoSpace domain. These tests pin the replacement: the
    // structural half is recomputed from the commitment, the agreement half is
    // a two-thirds signature quorum by the registered authorities, and a
    // payload with no proof in it finalizes nothing.
    // -----------------------------------------------------------------------

    use crate::crypto::primitives::KeyPair;

    struct DagFamilyFixture {
        domain: ConsensusDomain,
        keys: Vec<KeyPair>,
        authorities: Vec<crate::core::address::Address>,
    }

    fn dag_family_fixture(kind: ConsensusKind, id: DomainId, adapter: &str) -> DagFamilyFixture {
        let mut domain = default_domain(id, kind, 45262, adapter, 1);
        let mut keys = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xC0 + i;
            let key = KeyPair::from_seed(&seed).expect("test keypair");
            authorities.push(crate::core::address::Address::from(key.public_key_bytes()));
            keys.push(key);
        }
        // The quorum is a fraction of the declared set, so the set has to be
        // the one the domain registered: an unbound set lets a proof choose
        // its own denominator.
        domain.validator_set_hash =
            poa_authority_set_hash(&domain, &authorities).expect("set hash");
        DagFamilyFixture {
            domain,
            keys,
            authorities,
        }
    }

    fn sigs(
        fixture: &DagFamilyFixture,
        msg: &[u8],
        signers: &[usize],
    ) -> Vec<PoAAuthoritySignature> {
        signers
            .iter()
            .map(|i| PoAAuthoritySignature {
                authority: fixture.authorities[*i],
                signature: fixture.keys[*i].sign(msg).to_vec(),
            })
            .collect()
    }

    fn two_thirds_of_four() -> Vec<usize> {
        // ceil(4 * 2 / 3) = 3.
        vec![0, 1, 2]
    }

    #[test]
    fn dag_family_adapters_refuse_length_based_proofs() {
        // The regression this slice removes: a 64-byte opaque payload used to
        // finalize a DAG, a PoH and a PoSpace domain.
        let payload = FinalityProof::Raw(vec![0xAB; 64]);
        let dag: &dyn DomainFinalityAdapter = &DagFinalityAdapter;
        let poh: &dyn DomainFinalityAdapter = &PohFinalityAdapter;
        let pospace: &dyn DomainFinalityAdapter = &PospaceFinalityAdapter;
        for (kind, adapter, name) in [
            (ConsensusKind::Dag, dag, "DAG"),
            (ConsensusKind::Poh, poh, "PoH"),
            (ConsensusKind::Pospace, pospace, "PoSpace"),
        ] {
            let fixture = dag_family_fixture(kind.clone(), 1, adapter.adapter_name());
            let commitment = commitment(kind.clone());
            let verdict = adapter.verify_finality(&fixture.domain, &commitment, &payload);
            assert!(
                !matches!(verdict, Ok(FinalityStatus::Finalized)),
                "{name} must not accept an opaque payload as finality, got {verdict:?}"
            );
        }
    }

    #[test]
    fn dag_anchor_quorum_finalizes_on_a_derived_anchor() {
        let fixture = dag_family_fixture(ConsensusKind::Dag, 1, "dag-tip-vote-v1");
        let commitment = commitment(ConsensusKind::Dag);
        let round = 12u64;
        let parent_anchor = commitment.parent_domain_block_hash;
        let anchor = dag_anchor_hash(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            parent_anchor,
            commitment.domain_block_hash,
        );
        let msg = dag_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            anchor,
            parent_anchor,
            &commitment,
        );
        let proof = FinalityProof::Dag {
            round,
            anchor,
            parent_anchor,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &two_thirds_of_four()),
        };
        assert_eq!(
            DagFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Finalized
        );
    }

    #[test]
    fn dag_anchor_must_be_derived_from_the_commitment() {
        let fixture = dag_family_fixture(ConsensusKind::Dag, 1, "dag-tip-vote-v1");
        let commitment = commitment(ConsensusKind::Dag);
        let round = 1u64;
        let parent_anchor = commitment.parent_domain_block_hash;
        // An anchor the submitter made up. The signatures below are genuine,
        // which is the point: real signatures over a lie must still be refused.
        let anchor = [9u8; 32];
        let msg = dag_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            anchor,
            parent_anchor,
            &commitment,
        );
        let proof = FinalityProof::Dag {
            round,
            anchor,
            parent_anchor,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &two_thirds_of_four()),
        };
        assert!(matches!(
            DagFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn dag_parent_anchor_must_match_the_commitment_parent() {
        let fixture = dag_family_fixture(ConsensusKind::Dag, 1, "dag-tip-vote-v1");
        let commitment = commitment(ConsensusKind::Dag);
        let round = 2u64;
        let parent_anchor = [7u8; 32];
        let anchor = dag_anchor_hash(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            parent_anchor,
            commitment.domain_block_hash,
        );
        let msg = dag_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            anchor,
            parent_anchor,
            &commitment,
        );
        let proof = FinalityProof::Dag {
            round,
            anchor,
            parent_anchor,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &two_thirds_of_four()),
        };
        let verdict = DagFinalityAdapter
            .verify_finality(&fixture.domain, &commitment, &proof)
            .expect("verdict");
        assert!(
            matches!(verdict, FinalityStatus::Rejected(_)),
            "a parent anchor the commitment does not name must be refused, got {verdict:?}"
        );
    }

    #[test]
    fn dag_quorum_below_two_thirds_is_pending() {
        let fixture = dag_family_fixture(ConsensusKind::Dag, 1, "dag-tip-vote-v1");
        let commitment = commitment(ConsensusKind::Dag);
        let round = 3u64;
        let parent_anchor = commitment.parent_domain_block_hash;
        let anchor = dag_anchor_hash(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            parent_anchor,
            commitment.domain_block_hash,
        );
        let msg = dag_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            anchor,
            parent_anchor,
            &commitment,
        );
        let proof = FinalityProof::Dag {
            round,
            anchor,
            parent_anchor,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &[0, 1]),
        };
        assert_eq!(
            DagFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Pending {
                required_depth: 3,
                observed_depth: 2,
            }
        );
    }

    #[test]
    fn dag_signature_from_a_non_authority_is_rejected() {
        let fixture = dag_family_fixture(ConsensusKind::Dag, 1, "dag-tip-vote-v1");
        let commitment = commitment(ConsensusKind::Dag);
        let round = 4u64;
        let parent_anchor = commitment.parent_domain_block_hash;
        let anchor = dag_anchor_hash(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            parent_anchor,
            commitment.domain_block_hash,
        );
        let msg = dag_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            round,
            anchor,
            parent_anchor,
            &commitment,
        );
        // An outsider signs perfectly well; it is simply not a member.
        let outsider = KeyPair::from_seed(&[0xEE; 32]).expect("test keypair");
        let outsider_address = crate::core::address::Address::from(outsider.public_key_bytes());
        let mut signatures = sigs(&fixture, &msg, &[0, 1]);
        signatures.push(PoAAuthoritySignature {
            authority: outsider_address,
            signature: outsider.sign(&msg).to_vec(),
        });
        let proof = FinalityProof::Dag {
            round,
            anchor,
            parent_anchor,
            authorities: fixture.authorities.clone(),
            signatures,
        };
        assert!(matches!(
            DagFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));
    }

    fn poh_ladder(seed: Hash32, ticks: usize) -> Vec<Hash32> {
        let mut chain = vec![seed];
        for _ in 1..ticks {
            let next = poh_next_tick(&chain[chain.len() - 1]);
            chain.push(next);
        }
        chain
    }

    #[test]
    fn poh_ladder_must_replay_tick_by_tick() {
        let fixture = dag_family_fixture(ConsensusKind::Poh, 1, "poh-hash-chain-v1");
        let mut commitment = commitment(ConsensusKind::Poh);
        commitment.parent_domain_block_hash = [0x5Au8; 32];
        let mut chain = poh_ladder([5u8; 32], 4);
        // One substituted tick breaks every later step, which is exactly what
        // recomputation catches and a length check never did.
        chain[2] = [0x77u8; 32];
        let last = chain[chain.len() - 1];
        let root = poh_ladder_root(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            commitment.domain_block_hash,
            last,
            chain.len() as u64,
        );
        let msg = poh_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            root,
            &commitment,
        );
        let proof = FinalityProof::Poh {
            chain,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &two_thirds_of_four()),
        };
        assert!(matches!(
            PohFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn poh_ladder_is_bounded_and_needs_steps() {
        let fixture = dag_family_fixture(ConsensusKind::Poh, 1, "poh-hash-chain-v1");
        let mut commitment = commitment(ConsensusKind::Poh);
        commitment.parent_domain_block_hash = [0x5Au8; 32];

        let single = FinalityProof::Poh {
            chain: vec![[1u8; 32]],
            authorities: fixture.authorities.clone(),
            signatures: Vec::new(),
        };
        assert!(matches!(
            PohFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &single)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));

        let oversized = FinalityProof::Poh {
            chain: vec![[1u8; 32]; DAG_FAMILY_MAX_POH_TICKS + 1],
            authorities: fixture.authorities.clone(),
            signatures: Vec::new(),
        };
        assert!(matches!(
            PohFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &oversized)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn poh_ladder_finalizes_when_the_ladder_replays_and_the_quorum_signs() {
        let fixture = dag_family_fixture(ConsensusKind::Poh, 1, "poh-hash-chain-v1");
        let mut commitment = commitment(ConsensusKind::Poh);
        commitment.parent_domain_block_hash = [0x5Au8; 32];
        let chain = poh_ladder([5u8; 32], 5);
        let last = chain[chain.len() - 1];
        let root = poh_ladder_root(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            commitment.domain_block_hash,
            last,
            chain.len() as u64,
        );
        let msg = poh_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            root,
            &commitment,
        );
        let proof = FinalityProof::Poh {
            chain,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &two_thirds_of_four()),
        };
        assert_eq!(
            PohFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Finalized
        );
    }

    /// A prover whose plot reaches `bits` leading zero bits for `config_hash`.
    /// Harvesting a plot is a search - that is the whole point of a space-time
    /// proof - so the test performs one instead of pretending the id is free.
    fn prover_with_quality(
        config_hash: &Hash32,
        bits: u32,
        domain: &ConsensusDomain,
        commitment: &DomainCommitment,
    ) -> (KeyPair, crate::core::address::Address, Hash32) {
        let challenge = pospace_challenge(domain, commitment);
        for nonce in 0u32..8_000_000 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&nonce.to_le_bytes());
            let key = KeyPair::from_seed(&seed).expect("test keypair");
            let address = crate::core::address::Address::from(key.public_key_bytes());
            let plot_id = pospace_plot_id(&address, config_hash);
            if leading_zero_bits(&pospace_quality(&plot_id, &challenge)) >= bits {
                return (key, address, plot_id);
            }
        }
        panic!("no plot reached {bits} quality bits in the search budget");
    }

    fn pospace_proof(
        fixture: &DagFamilyFixture,
        commitment: &DomainCommitment,
        declared_bits: u32,
    ) -> FinalityProof {
        let (prover_key, prover, plot_id) = prover_with_quality(
            &fixture.domain.config_hash,
            DAG_FAMILY_QUALITY_BITS,
            &fixture.domain,
            commitment,
        );
        let commit_msg = poa_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            commitment,
        );
        // The prover must also be one of the domain's authorities.
        let mut authorities = fixture.authorities.clone();
        authorities[0] = prover;
        let mut keys = fixture.keys.clone();
        keys[0] = prover_key;
        let local = DagFamilyFixture {
            domain: fixture.domain.clone(),
            keys,
            authorities: authorities.clone(),
        };
        let msg = pospace_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            plot_id,
            declared_bits,
            commitment,
        );
        FinalityProof::Pospace {
            prover,
            plot_id,
            quality_bits: declared_bits,
            prover_signature: local.keys[0].sign(&commit_msg).to_vec(),
            authorities,
            signatures: sigs(&local, &msg, &[0, 1, 2]),
        }
    }

    #[test]
    fn pospace_plot_is_recomputed_for_the_commitment_challenge() {
        let mut fixture = dag_family_fixture(ConsensusKind::Pospace, 1, "pospace-plot-v1");
        // The prover becomes authority 0; re-derive the registered set so the
        // quorum is measured against the set that actually signs.
        let commitment = commitment(ConsensusKind::Pospace);
        let (prover_key, prover, _plot) = prover_with_quality(
            &fixture.domain.config_hash,
            DAG_FAMILY_QUALITY_BITS,
            &fixture.domain,
            &commitment,
        );
        fixture.authorities[0] = prover;
        fixture.keys[0] = prover_key;
        fixture.domain.validator_set_hash =
            poa_authority_set_hash(&fixture.domain, &fixture.authorities).expect("set hash");

        let proof = pospace_proof(&fixture, &commitment, DAG_FAMILY_QUALITY_BITS);
        assert_eq!(
            PospaceFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Finalized
        );

        // The same proof against a different commitment: the challenge changes,
        // the quality no longer reaches the floor, and the claim is refused.
        let mut other = commitment;
        domain_height_bump(&mut other);
        let verdict = PospaceFinalityAdapter
            .verify_finality(&fixture.domain, &other, &proof)
            .expect("verdict");
        assert!(
            matches!(
                verdict,
                FinalityStatus::Pending { .. } | FinalityStatus::Rejected(_)
            ),
            "a plot proved for one commitment must not finalize another, got {verdict:?}"
        );
    }

    fn domain_height_bump(commitment: &mut DomainCommitment) {
        commitment.domain_height += 1;
    }

    #[test]
    fn pospace_declared_quality_must_match_the_recomputed_bits() {
        let mut fixture = dag_family_fixture(ConsensusKind::Pospace, 1, "pospace-plot-v1");
        let commitment = commitment(ConsensusKind::Pospace);
        let (prover_key, prover, _plot) = prover_with_quality(
            &fixture.domain.config_hash,
            DAG_FAMILY_QUALITY_BITS,
            &fixture.domain,
            &commitment,
        );
        fixture.authorities[0] = prover;
        fixture.keys[0] = prover_key;
        fixture.domain.validator_set_hash =
            poa_authority_set_hash(&fixture.domain, &fixture.authorities).expect("set hash");

        // Over-claiming the work is a lie the verifier can check.
        let inflated = pospace_proof(&fixture, &commitment, DAG_FAMILY_QUALITY_BITS + 1);
        assert!(matches!(
            PospaceFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &inflated)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn pospace_plot_of_another_prover_is_refused() {
        let mut fixture = dag_family_fixture(ConsensusKind::Pospace, 1, "pospace-plot-v1");
        let commitment = commitment(ConsensusKind::Pospace);
        let (prover_key, prover, _plot) = prover_with_quality(
            &fixture.domain.config_hash,
            DAG_FAMILY_QUALITY_BITS,
            &fixture.domain,
            &commitment,
        );
        fixture.authorities[0] = prover;
        fixture.keys[0] = prover_key;
        fixture.domain.validator_set_hash =
            poa_authority_set_hash(&fixture.domain, &fixture.authorities).expect("set hash");

        let real = pospace_proof(&fixture, &commitment, DAG_FAMILY_QUALITY_BITS);
        let FinalityProof::Pospace { plot_id, .. } = real else {
            panic!("expected a PoSpace proof");
        };
        // The same plot id presented by a different prover: the id would have
        // to be derived from that prover's key, and it is not.
        let thief = crate::core::address::Address::from([0x33u8; 32]);
        let stolen = FinalityProof::Pospace {
            prover: thief,
            plot_id,
            quality_bits: DAG_FAMILY_QUALITY_BITS,
            prover_signature: Vec::new(),
            authorities: fixture.authorities.clone(),
            signatures: Vec::new(),
        };
        assert!(matches!(
            PospaceFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &stolen)
                .expect("verdict"),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn dag_family_registration_requires_its_own_adapter() {
        for (kind, adapter) in [
            (ConsensusKind::Dag, "dag-tip-vote-v1"),
            (ConsensusKind::Poh, "poh-hash-chain-v1"),
            (ConsensusKind::Pospace, "pospace-plot-v1"),
        ] {
            let good = default_domain(11, kind.clone(), 45262, adapter, 1);
            assert!(
                crate::settlement::domains::validate_domain_registration(&good).is_ok(),
                "{kind:?} must register with its own adapter"
            );
            // Another family's adapter is not interchangeable.
            let crossed = default_domain(12, kind.clone(), 45262, "poa-authority-quorum", 1);
            assert!(
                crate::settlement::domains::validate_domain_registration(&crossed).is_err(),
                "{kind:?} must not register under poa-authority-quorum"
            );
        }
    }

    #[test]
    fn poh_structural_ladder_needs_a_bound_parent() {
        // This tree's PoH adapter refuses an above-genesis commitment with a
        // zero parent, so a structural proof must be presented for a
        // commitment that names one.
        let fixture = dag_family_fixture(ConsensusKind::Poh, 1, "poh-hash-chain-v1");
        let mut commitment = commitment(ConsensusKind::Poh);
        commitment.parent_domain_block_hash = [0x5Au8; 32];
        let chain = poh_ladder([9u8; 32], 3);
        let last = chain[chain.len() - 1];
        let root = poh_ladder_root(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            commitment.domain_block_hash,
            last,
            chain.len() as u64,
        );
        let msg = poh_commit_signing_message(
            fixture.domain.domain_chain_id,
            fixture.domain.id,
            root,
            &commitment,
        );
        let proof = FinalityProof::Poh {
            chain,
            authorities: fixture.authorities.clone(),
            signatures: sigs(&fixture, &msg, &two_thirds_of_four()),
        };
        assert_eq!(
            PohFinalityAdapter
                .verify_finality(&fixture.domain, &commitment, &proof)
                .expect("verdict"),
            FinalityStatus::Finalized
        );
    }

    // ---- DAG / PoH / PoSpace delegation doors ----
    //
    // The structural-quorum replacements (DAG anchors, PoH ladders, PoSpace
    // plot qualities) are pinned above. These tests pin what remains around
    // them: proof families the adapter does not speak error out, foreign
    // domains and foreign chains are refused, the PoH parent-binding and the
    // PoSpace zero-hash guards fire before any proof is judged, and the
    // PoSpace delegation to the PoA quorum verifier finalizes with real
    // signatures.
    //
    fn delegated_quorum_world(
        id: DomainId,
        kind: ConsensusKind,
        adapter: &'static str,
    ) -> (ConsensusDomain, DomainCommitment) {
        let mut domain = default_domain(id, kind.clone(), 45262, adapter, 0);
        domain.bridge_enabled = false;
        let mut commitment = commitment(kind);
        commitment.domain_id = domain.id;
        (domain, commitment)
    }

    #[test]
    fn dag_finality_rejects_a_poa_proof() {
        // A DAG domain takes a BFT certificate only; a PoA proof errors out.
        let (domain, commitment) =
            delegated_quorum_world(42, ConsensusKind::Dag, "dag-tip-vote-v1");
        assert!(DagFinalityAdapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::PoA {
                    authorities: vec![],
                    signatures: vec![],
                },
            )
            .is_err());
    }

    #[test]
    fn dag_finality_rejects_a_commitment_for_another_domain() {
        let (domain, mut commitment) =
            delegated_quorum_world(42, ConsensusKind::Dag, "dag-tip-vote-v1");
        commitment.domain_id = 99;
        let proof = FinalityProof::Bft {
            round: 0,
            commit_hash: commitment.domain_block_hash,
            cert: FinalityCert {
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                epoch: 0,
                checkpoint_height: commitment.domain_height,
                checkpoint_hash: hex::encode(commitment.domain_block_hash),
                agg_sig_bls: vec![],
                bitmap: vec![],
                set_hash: String::new(),
                seat_table_version: 0,
            },
            validator_snapshot: ValidatorSetSnapshot::new(0, vec![]),
        };
        assert!(matches!(
            DagFinalityAdapter
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn dag_finality_rejects_a_certificate_for_another_chain_id() {
        let (domain, commitment) =
            delegated_quorum_world(42, ConsensusKind::Dag, "dag-tip-vote-v1");
        let mut snapshot = ValidatorSetSnapshot::new(0, vec![]);
        snapshot.validators = vec![crate::chain::finality::ValidatorEntry {
            address: crate::core::address::Address::from([9u8; 32]),
            stake: 1,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: Vec::new(),
        }];
        // The certificate was signed under a foreign chain id: the BFT
        // delegation must refuse it before any quorum math.
        let cert = FinalityCert {
            chain_id: 77,
            epoch: 0,
            checkpoint_height: commitment.domain_height,
            checkpoint_hash: hex::encode(commitment.domain_block_hash),
            agg_sig_bls: vec![],
            bitmap: vec![],
            set_hash: snapshot.set_hash.clone(),
            seat_table_version: 0,
        };
        let status = DagFinalityAdapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::Bft {
                    round: 0,
                    commit_hash: commitment.domain_block_hash,
                    cert,
                    validator_snapshot: snapshot,
                },
            )
            .expect("a foreign chain id is a refusal, not an error");
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("chain id")),
            "a certificate signed under another chain id was not refused: {status:?}"
        );
    }

    #[test]
    fn poh_finality_rejects_a_zero_parent_above_height_one() {
        // The harness commitment is at height 10 with a zero parent: a PoH
        // commitment above height 1 must bind the hash chain it extends.
        let (domain, commitment) =
            delegated_quorum_world(43, ConsensusKind::Poh, "poh-hash-chain-v1");
        assert!(matches!(
            PohFinalityAdapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::Bft {
                        round: 0,
                        commit_hash: commitment.domain_block_hash,
                        cert: FinalityCert {
                            chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                            epoch: 0,
                            checkpoint_height: commitment.domain_height,
                            checkpoint_hash: hex::encode(commitment.domain_block_hash),
                            agg_sig_bls: vec![],
                            bitmap: vec![],
                            set_hash: String::new(),
                            seat_table_version: 0,
                        },
                        validator_snapshot: ValidatorSetSnapshot::new(0, vec![]),
                    },
                )
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn poh_finality_rejects_a_poa_proof() {
        // PoH delegates to PoS or BFT quorums; a PoA proof errors out. The
        // parent must be non-zero so the parent-binding guard lets the proof
        // reach the variant check.
        let (domain, mut commitment) =
            delegated_quorum_world(43, ConsensusKind::Poh, "poh-hash-chain-v1");
        commitment.parent_domain_block_hash = [0x77u8; 32];
        assert!(PohFinalityAdapter
            .verify_finality(
                &domain,
                &commitment,
                &FinalityProof::PoA {
                    authorities: vec![],
                    signatures: vec![],
                },
            )
            .is_err());
    }

    #[test]
    fn pospace_finality_rejects_a_zero_block_hash() {
        let (domain, mut commitment) =
            delegated_quorum_world(44, ConsensusKind::Pospace, "pospace-plot-v1");
        commitment.domain_block_hash = [0u8; 32];
        assert!(matches!(
            PospaceFinalityAdapter
                .verify_finality(
                    &domain,
                    &commitment,
                    &FinalityProof::PoA {
                        authorities: vec![],
                        signatures: vec![],
                    },
                )
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn pospace_finality_accepts_a_registered_poa_quorum() {
        use crate::crypto::primitives::KeyPair;
        let (mut domain, commitment) =
            delegated_quorum_world(44, ConsensusKind::Pospace, "pospace-plot-v1");
        let mut kps = Vec::new();
        let mut authorities = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xC0 + i;
            let kp = KeyPair::from_seed(&seed).unwrap();
            authorities.push(crate::core::address::Address::from(kp.public_key_bytes()));
            kps.push(kp);
        }
        domain.validator_set_hash = poa_authority_set_hash(&domain, &authorities).unwrap();
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        let sig = |i: usize| PoAAuthoritySignature {
            authority: authorities[i],
            signature: kps[i].sign(&msg).to_vec(),
        };
        // 3 of 4 distinct signers meet ceil(4*2/3): the PoSpace adapter's
        // delegation to the PoA quorum verifier finalizes end to end.
        let proof = FinalityProof::PoA {
            authorities: authorities.clone(),
            signatures: vec![sig(0), sig(1), sig(2)],
        };
        assert_eq!(
            PospaceFinalityAdapter
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Finalized
        );
    }

    #[test]
    fn pospace_finality_rejects_an_unregistered_poa_set() {
        use crate::crypto::primitives::KeyPair;
        let (mut domain, commitment) =
            delegated_quorum_world(44, ConsensusKind::Pospace, "pospace-plot-v1");
        let mut honest = Vec::new();
        let mut seed = [0u8; 32];
        seed[0] = 0xC9;
        let kp = KeyPair::from_seed(&seed).unwrap();
        honest.push(crate::core::address::Address::from(kp.public_key_bytes()));
        domain.validator_set_hash = poa_authority_set_hash(&domain, &honest).unwrap();
        // An attacker-chosen set that never registered must not choose its
        // own denominator.
        let mut attacker_auths = Vec::new();
        let mut attacker_sigs = Vec::new();
        let msg = poa_commit_signing_message(domain.domain_chain_id, domain.id, &commitment);
        for i in 0..3u8 {
            let mut seed = [0u8; 32];
            seed[0] = 0xE0 + i;
            let kp = KeyPair::from_seed(&seed).unwrap();
            let address = crate::core::address::Address::from(kp.public_key_bytes());
            attacker_auths.push(address);
            attacker_sigs.push(PoAAuthoritySignature {
                authority: address,
                signature: kp.sign(&msg).to_vec(),
            });
        }
        let proof = FinalityProof::PoA {
            authorities: attacker_auths,
            signatures: attacker_sigs,
        };
        assert!(matches!(
            PospaceFinalityAdapter
                .verify_finality(&domain, &commitment, &proof)
                .unwrap(),
            FinalityStatus::Rejected(_)
        ));
    }

    #[test]
    fn dag_poh_pospace_and_attestation_pq_proofs_finalize_observe_ml_dsa_and_refuse_tampering() {
        use crate::consensus::authority_signature::sign_poa;
        use crate::crypto::authority::AuthorityKeypair;
        use crate::crypto::scheme::{SchemeId, SchemeStatusRegistry};

        let make_pq_set = |domain: &mut ConsensusDomain, seeds: &[[u8; 32]; 4]| {
            let mut kps = Vec::with_capacity(4);
            let mut auths = Vec::with_capacity(4);
            for (idx, ed_seed) in seeds.iter().enumerate() {
                let kp = AuthorityKeypair::from_seeds(&[(idx as u8) + 0x41; 32], ed_seed)
                    .expect("validator authority keypair");
                let pub_key = kp.public_key();
                let pub_enc = pub_key.encode();
                let addr = crate::core::address::Address::from(pub_key.ed);
                auths.push(PoAAuthorityKey {
                    authority: addr,
                    public_key: pub_enc,
                });
                kps.push(kp);
            }
            domain.validator_set_hash = poa_pq_authority_set_hash(domain, &auths).expect("pq hash");
            (kps, auths)
        };
        let sign_quorum = |kps: &[AuthorityKeypair], auths: &[PoAAuthorityKey], digest: &Hash32| {
            [0usize, 1, 2]
                .into_iter()
                .map(|i| PoAAuthoritySignature {
                    authority: auths[i].authority,
                    signature: sign_poa(
                        &SchemeStatusRegistry::genesis(),
                        &kps[i],
                        digest,
                        &[0x5a; 32],
                    )
                    .expect("sign_poa"),
                })
                .collect::<Vec<_>>()
        };

        let base_seeds = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];

        // 1. DagPq
        let mut dag_domain = default_domain(31, ConsensusKind::Dag, 9001, "dag-tip-vote-v1", 1);
        let (kps, auths) = make_pq_set(&mut dag_domain, &base_seeds);
        let mut dag_com = commitment(ConsensusKind::Dag);
        dag_com.domain_id = dag_domain.id;
        dag_com.validator_set_hash = dag_domain.validator_set_hash;
        dag_com.parent_domain_block_hash = [0x09; 32];
        let anchor = dag_anchor_hash(
            dag_domain.domain_chain_id,
            dag_domain.id,
            7,
            dag_com.parent_domain_block_hash,
            dag_com.domain_block_hash,
        );
        let dag_digest = dag_pq_commit_digest(
            dag_domain.domain_chain_id,
            dag_domain.id,
            7,
            anchor,
            dag_com.parent_domain_block_hash,
            &dag_com,
        );
        let dag_proof = FinalityProof::DagPq {
            round: 7,
            anchor,
            parent_anchor: dag_com.parent_domain_block_hash,
            authorities: auths.clone(),
            signatures: sign_quorum(&kps, &auths, &dag_digest),
        };
        assert!(!dag_proof.is_classical_only_quorum());
        assert_eq!(
            DagFinalityAdapter
                .verify_finality(&dag_domain, &dag_com, &dag_proof)
                .expect("dag pq"),
            FinalityStatus::Finalized
        );
        assert_eq!(
            DagFinalityAdapter.observed_schemes(&dag_proof),
            vec![
                ObservedScheme::Scheme(SchemeId::ED25519),
                ObservedScheme::Scheme(SchemeId::ML_DSA_87),
            ]
        );
        // Flip one byte in the ML-DSA-87 half of signature 0 -> Rejected.
        let mut bad_dag = dag_proof.clone();
        if let FinalityProof::DagPq { signatures, .. } = &mut bad_dag {
            let last = signatures[0].signature.len() - 1;
            signatures[0].signature[last] ^= 0x01;
        }
        assert!(matches!(
            DagFinalityAdapter
                .verify_finality(&dag_domain, &dag_com, &bad_dag)
                .expect("tampered dag pq"),
            FinalityStatus::Rejected(_)
        ));
        assert!(
            crate::settlement::domains::CommitmentAttestation::for_proof(&dag_domain, &dag_proof)
                .event_root
        );

        // 2. PohPq
        let mut poh_domain = default_domain(32, ConsensusKind::Poh, 9002, "poh-hash-chain-v1", 1);
        let (kps, auths) = make_pq_set(&mut poh_domain, &base_seeds);
        let mut poh_com = commitment(ConsensusKind::Poh);
        poh_com.domain_id = poh_domain.id;
        poh_com.validator_set_hash = poh_domain.validator_set_hash;
        poh_com.parent_domain_block_hash = [0x0a; 32];
        let mut chain = vec![poh_com.parent_domain_block_hash];
        for _ in 0..4 {
            let next = poh_next_tick(chain.last().expect("non-empty"));
            chain.push(next);
        }
        let ladder_root = poh_ladder_root(
            poh_domain.domain_chain_id,
            poh_domain.id,
            poh_com.domain_block_hash,
            *chain.last().expect("last"),
            chain.len() as u64,
        );
        let poh_digest = poh_pq_commit_digest(
            poh_domain.domain_chain_id,
            poh_domain.id,
            ladder_root,
            chain[0],
            &poh_com,
        );
        let poh_proof = FinalityProof::PohPq {
            chain,
            authorities: auths.clone(),
            signatures: sign_quorum(&kps, &auths, &poh_digest),
        };
        assert!(!poh_proof.is_classical_only_quorum());
        assert_eq!(
            PohFinalityAdapter
                .verify_finality(&poh_domain, &poh_com, &poh_proof)
                .expect("poh pq"),
            FinalityStatus::Finalized
        );

        // 3. PospacePq
        let mut pos_domain = default_domain(33, ConsensusKind::Pospace, 9003, "pospace-plot-v1", 1);
        pos_domain.config_hash = [0x7c; 32];
        let mut pos_com = commitment(ConsensusKind::Pospace);
        pos_com.domain_id = pos_domain.id;
        // Grind an Ed25519 seed whose derived plot meets DAG_FAMILY_QUALITY_BITS.
        let mut winning_seed = [0u8; 32];
        let mut winning_plot = [0u8; 32];
        let mut winning_bits = 0u32;
        let challenge = pospace_challenge(&pos_domain, &pos_com);
        for nonce in 0u64..100_000 {
            let mut seed = [0x80u8; 32];
            seed[..8].copy_from_slice(&nonce.to_le_bytes());
            let ed = crate::crypto::primitives::KeyPair::from_seed(&seed).expect("seed");
            let addr = crate::core::address::Address::from(ed.public_key_bytes());
            let plot = pospace_plot_id(&addr, &pos_domain.config_hash);
            let q = leading_zero_bits(&pospace_quality(&plot, &challenge));
            if q >= DAG_FAMILY_QUALITY_BITS {
                winning_seed = seed;
                winning_plot = plot;
                winning_bits = q;
                break;
            }
        }
        let pos_seeds = [winning_seed, [0x22; 32], [0x33; 32], [0x44; 32]];
        let (kps, auths) = make_pq_set(&mut pos_domain, &pos_seeds);
        pos_com.validator_set_hash = pos_domain.validator_set_hash;
        let prover = auths[0].authority;
        let pos_digest = pospace_pq_commit_digest(
            pos_domain.domain_chain_id,
            pos_domain.id,
            &prover,
            winning_plot,
            winning_bits,
            &pos_com,
        );
        let prover_signature = sign_poa(
            &SchemeStatusRegistry::genesis(),
            &kps[0],
            &pos_digest,
            &[0x3c; 32],
        )
        .expect("prover pq sig");
        let pos_proof = FinalityProof::PospacePq {
            prover,
            plot_id: winning_plot,
            quality_bits: winning_bits,
            prover_signature,
            authorities: auths.clone(),
            signatures: sign_quorum(&kps, &auths, &pos_digest),
        };
        assert!(!pos_proof.is_classical_only_quorum());
        assert_eq!(
            PospaceFinalityAdapter
                .verify_finality(&pos_domain, &pos_com, &pos_proof)
                .expect("pospace pq"),
            FinalityStatus::Finalized
        );

        // 4. AiInference accepts PoAPq for mainnet finality.
        let mut ai_domain = default_domain(
            34,
            ConsensusKind::AiInference,
            9004,
            crate::domain::types::AI_INFERENCE_ADAPTER,
            1,
        );
        let (kps, auths) = make_pq_set(&mut ai_domain, &base_seeds);
        let mut ai_com = commitment(ConsensusKind::AiInference);
        ai_com.domain_id = ai_domain.id;
        ai_com.validator_set_hash = ai_domain.validator_set_hash;
        let ai_digest = poa_commit_digest(ai_domain.domain_chain_id, ai_domain.id, &ai_com);
        let ai_proof = FinalityProof::PoAPq {
            authorities: auths.clone(),
            signatures: sign_quorum(&kps, &auths, &ai_digest),
        };
        assert_eq!(
            AiInferenceFinalityAdapter
                .verify_finality_in(
                    &SchemeStatusRegistry::genesis(),
                    &ai_domain,
                    &ai_com,
                    &ai_proof
                )
                .expect("ai pq"),
            FinalityStatus::Finalized
        );
        assert_eq!(
            AiInferenceFinalityAdapter.observed_schemes(&ai_proof),
            vec![
                ObservedScheme::Scheme(SchemeId::ED25519),
                ObservedScheme::Scheme(SchemeId::ML_DSA_87),
            ]
        );
    }

    // --- PoH / PoSpace commitment binding (previously tautological) ----------

    /// A `PoH` commitment that continues its parent over a full slot.
    fn poh_commitment(parent: [u8; 32], height: u64) -> DomainCommitment {
        // The digest the adapter accepts is derived through the same public
        // door the producers use; the slot budget comes from the default config.
        let steps = crate::consensus::poh::HASHES_PER_SLOT;
        let digest = crate::consensus::poh::commitment_digest(&parent, height, steps);
        DomainCommitment {
            domain_id: 702,
            domain_height: height,
            domain_block_hash: digest,
            parent_domain_block_hash: parent,
            state_root: [0x77; 32],
            tx_root: [0x44; 32],
            event_root: [0x55; 32],
            finality_proof_hash: [0x66; 32],
            consensus_kind: crate::domain::ConsensusKind::Poh,
            validator_set_hash: [0x11; 32],
            timestamp_ms: 1_700_000_000_000,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        }
    }

    fn poh_domain() -> ConsensusDomain {
        let mut domain = crate::domain::default_domain(
            702,
            crate::domain::ConsensusKind::Poh,
            70_102,
            "poh-hash-chain-v1",
            1,
        );
        domain.validator_set_hash = [0x11; 32];
        domain
    }

    #[test]
    fn a_poh_commitment_that_does_not_continue_its_parent_is_rejected() {
        let domain = poh_domain();
        let parent = [0x91; 32];
        let good = poh_commitment(parent, 5);
        // The quorum half is reached only after the PoH half passes, so a
        // proof this adapter would otherwise refuse for its shape is enough to
        // show which check fired. `Raw` is refused at the match, and the
        // rejection below happens before it.
        let raw = FinalityProof::Raw(vec![0xA1; 64]);

        let good_status = PohFinalityAdapter
            .verify_finality(&domain, &good, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&good_status, FinalityStatus::Rejected(reason) if reason.contains("raw bytes")),
            "the PoH half passed and the refusal came from the quorum half: {good_status:?}"
        );

        // Re-point the commitment at a different parent, keeping the digest.
        let mut repointed = good.clone();
        repointed.parent_domain_block_hash = [0x92; 32];
        let status = PohFinalityAdapter
            .verify_finality(&domain, &repointed, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("continue the parent digest")),
            "a re-pointed parent must be refused by the PoH half: {status:?}"
        );

        // Claim a different height, keeping the digest.
        let mut reheighted = good;
        reheighted.domain_height = 6;
        let status = PohFinalityAdapter
            .verify_finality(&domain, &reheighted, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("continue the parent digest")),
            "a re-pointed height must be refused by the PoH half: {status:?}"
        );
    }

    /// A `PoSpace` commitment that answers its parent-derived challenge.
    fn pospace_commitment(parent: [u8; 32], height: u64) -> DomainCommitment {
        let plot = [0x5Au8; 32];
        DomainCommitment {
            domain_id: 703,
            domain_height: height,
            domain_block_hash: crate::consensus::pospace::commitment_plot_response(
                &parent, height, &plot,
            ),
            parent_domain_block_hash: parent,
            state_root: plot,
            tx_root: [0x44; 32],
            event_root: [0x55; 32],
            finality_proof_hash: [0x66; 32],
            consensus_kind: crate::domain::ConsensusKind::Pospace,
            validator_set_hash: [0x11; 32],
            timestamp_ms: 1_700_000_000_000,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        }
    }

    fn pospace_domain() -> ConsensusDomain {
        let mut domain = crate::domain::default_domain(
            703,
            crate::domain::ConsensusKind::Pospace,
            70_103,
            "pospace-plot-v1",
            1,
        );
        domain.validator_set_hash = [0x11; 32];
        domain
    }

    #[test]
    fn a_pospace_commitment_without_a_parent_challenge_response_is_rejected() {
        let domain = pospace_domain();
        let parent = [0x93; 32];
        let good = pospace_commitment(parent, 4);
        let raw = FinalityProof::Raw(vec![0xB2; 64]);

        let good_status = PospaceFinalityAdapter
            .verify_finality(&domain, &good, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&good_status, FinalityStatus::Rejected(reason) if reason.contains("raw bytes")),
            "the plot half passed and the refusal came from the quorum half: {good_status:?}"
        );

        // Every mutation below passed the old check, which computed the
        // response from the fields it then verified it against.
        let mut repointed = good.clone();
        repointed.parent_domain_block_hash = [0x94; 32];
        let status = PospaceFinalityAdapter
            .verify_finality(&domain, &repointed, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("parent-derived challenge")),
            "a re-pointed parent must be refused by the plot half: {status:?}"
        );

        let mut replotted = good.clone();
        replotted.state_root = [0x5Bu8; 32];
        let status = PospaceFinalityAdapter
            .verify_finality(&domain, &replotted, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("parent-derived challenge")),
            "a re-pointed plot commitment must be refused: {status:?}"
        );

        let mut arbitrary = good;
        arbitrary.domain_block_hash = [0xCAu8; 32];
        let status = PospaceFinalityAdapter
            .verify_finality(&domain, &arbitrary, &raw)
            .expect("the adapter runs");
        assert!(
            matches!(&status, FinalityStatus::Rejected(reason) if reason.contains("parent-derived challenge")),
            "an arbitrary block hash must be refused: {status:?}"
        );
    }
}
