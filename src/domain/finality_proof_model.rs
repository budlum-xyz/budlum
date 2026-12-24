//! The shape of a finality proof: which commitment fields it binds, how its
//! signers are weighted, what the verifier had to trust first, and what "deep
//! enough" means for its family.
//!
//! # Why this exists
//!
//! `FinalityProof` is an enum and `DomainFinalityAdapter` is a trait, so a proof
//! can be verified. What the type system does not carry is **what a given
//! proof actually commits to**. That fact was written out by hand inside every
//! adapter, and the adapters disagree in substance: a Bitcoin SPV header binds a
//! transaction root and no state root, a ZK claim binds a state root and no
//! transaction root, and a BLS certificate binds a height and a block hash and
//! nothing else. A reader had to open each adapter to learn the difference, and
//! a caller had no way to ask.
//!
//! The claim "consensus of consensuses" is a claim about *composition*: proofs
//! from different families meet in one `GlobalBlockHeader`. Composition is only
//! auditable if the bound field set of each family is stated in one place
//! rather than inferred from each adapter's control flow. This module is the
//! vocabulary for that statement; the table itself is
//! [`FinalityProof::shape`](crate::domain::finality_adapter::FinalityProof::shape),
//! beside the enum it describes.
//!
//! # What it is not
//!
//! It is not a second verifier. Nothing here re-checks a signature, and the
//! shape is not trusted: an adapter that ignores its own shape still verifies
//! the way it always did. The value is that the table is written once, is
//! testable against every variant, and is the statement settlement checks
//! itself against before it anchors a root (see
//! `settlement::domains::verify_commitment_finality_observed`).
//!
//! # Stability
//!
//! `binds` is a `u32` bitset, not a struct of booleans, so a new bound can be
//! added without moving the value. The constants are append-only: a proof whose
//! shape changes from one release to the next is a proof whose meaning changed.

/// The proof binds `DomainCommitment::domain_height`.
pub const BINDS_HEIGHT: u32 = 1 << 0;
/// The proof binds `DomainCommitment::parent_domain_block_hash`.
pub const BINDS_PARENT_HASH: u32 = 1 << 1;
/// The proof binds `DomainCommitment::domain_block_hash`.
pub const BINDS_BLOCK_HASH: u32 = 1 << 2;
/// The proof binds `DomainCommitment::state_root`.
pub const BINDS_STATE_ROOT: u32 = 1 << 3;
/// The proof binds `DomainCommitment::tx_root`.
pub const BINDS_TX_ROOT: u32 = 1 << 4;
/// The proof binds `DomainCommitment::event_root`.
pub const BINDS_EVENT_ROOT: u32 = 1 << 5;
/// The proof binds `DomainCommitment::timestamp_ms`.
pub const BINDS_TIMESTAMP: u32 = 1 << 6;

/// How the signers of a quorum proof are weighted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumClass {
    /// Chainwork, not signers: the heaviest valid chain wins.
    WorkWeighted,
    /// Stake: the signed stake must exceed the threshold.
    StakeWeighted,
    /// One authority one vote, with no stake concept.
    AuthorityWeighted,
    /// No signer quorum at all: the proof carries its own verified statement,
    /// a validity proof or a claim registry entry, and what a verifier accepts
    /// is that statement rather than a set of signers.
    ProofCarrying,
}

/// What a verifier had to accept before the proof could be checked at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAnchor {
    /// The domain's registered `validator_set_hash`.
    RegisteredSet,
    /// The domain's declared `genesis_state_root`.
    GenesisStateRoot,
    /// A checkpoint the caller already trusts (a header window's first header).
    TrustedCheckpoint,
    /// The proof carries its own claim registry entry; no external anchor.
    ProofCarrying,
}

/// What "deep enough" means for the family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepthClass {
    /// A number of descendant headers.
    Confirmations,
    /// One block is final; depth is a liveness question, not a safety one.
    SingleBlock,
    /// A proof that is delayed by construction (a STARK behind its claim).
    ProofDelay,
}

/// What one proof family covers, stated once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalityProofShape {
    /// A bitset of the `BINDS_*` constants.
    pub binds: u32,
    pub quorum: QuorumClass,
    pub trust_anchor: TrustAnchor,
    pub depth: DepthClass,
}

/// Canonical identifier for each built-in external consensus family in
/// `crate::cross_domain::external`.
///
/// Paired one-to-one with `AdapterDescriptor::consensus_kind` so the bridge
/// seam can refuse a built-in family name whose descriptor was downgraded to
/// `TrustModel::TrustedParty`, a mismatched finality class, or a foreign time
/// unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub(crate) enum ExternalVerifierFamily {
    AptosJolteonBft = 1,
    AuxPowPop = 3,
    BabylonEots = 4,
    BasedPreconf = 5,
    BitcoinNakamotoPow = 6,
    BitVmCovenant = 7,
    CasperFfg = 8,
    ChainKeyNiDkg = 9,
    CelestiaDas = 10,
    BullsharkDagBft = 11,
    EthereumGasperSync = 12,
    GhostdagPow = 13,
    HeterogeneousMultiProver = 14,
    HoneyBadgerBft = 15,
    HotStuffChainedBft = 16,
    MinaSuccinctRecursive = 17,
    MysticetiDag = 18,
    NearDoomslugBft = 19,
    NipopowSuperblock = 20,
    OuroborosMithril = 21,
    PoSpaceVdf = 22,
    RestakingAvs = 23,
    SimplexBft = 24,
    SolanaTowerBft = 25,
    StarkValidityRollup = 26,
    StellarScp = 27,
    TendermintBft = 29,
    TonCatchainBft = 30,
    BudZkVmExecution = 31,
    PolkadotGrandpa = 32,
    AvalancheWarp = 33,
}

/// Refusal reasons when translating an external finality attestation into
/// [`FinalityProofShape`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExternalShapeError {
    /// The attestation carries `SecurityBacking::None`.
    EmptySecurityBacking,
    /// A signature backing carries zero threshold, zero weight, or fewer
    /// signers than its own threshold.
    DegenerateSignatureQuorum {
        signers: u64,
        required: u64,
        total_weight: u128,
    },
    /// A work-backed attestation reports zero accumulated difficulty bits.
    ZeroWorkBacking,
    /// An authority-backed attestation reports zero authorities.
    EmptyAuthoritySet,
    /// The attestation's `time_unit` disagrees with its adapter descriptor.
    TimeUnitMismatch {
        expected: crate::cross_domain::external::spec::TimeUnit,
        observed: crate::cross_domain::external::spec::TimeUnit,
    },
    /// A built-in consensus family was presented without a pinned trust anchor.
    MissingTrustAnchor { family: ExternalVerifierFamily },
    /// A built-in consensus family's descriptor drifted from its canonical
    /// finality kind, trust model, or time unit.
    FamilyProfileMismatch {
        family: ExternalVerifierFamily,
        reason: &'static str,
    },
    /// `TrustModel::TrustedParty` may never finalize a domain commitment.
    TrustedPartyBackingRefused,
    /// `attestation.security` contradicts the adapter's declared finality
    /// kind, trust model, or canonical verifier family.
    SecurityBackingMismatch {
        consensus_kind: String,
        reason: &'static str,
    },
}

impl std::fmt::Display for ExternalShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySecurityBacking => {
                f.write_str("external attestation carries no cryptographic security backing")
            }
            Self::DegenerateSignatureQuorum {
                signers,
                required,
                total_weight,
            } => write!(
                f,
                "degenerate signature quorum (signers={signers}, required={required}, total_weight={total_weight})"
            ),
            Self::ZeroWorkBacking => {
                f.write_str("work-backed external attestation carries zero difficulty bits")
            }
            Self::EmptyAuthoritySet => {
                f.write_str("authority-backed external attestation carries zero authorities")
            }
            Self::TimeUnitMismatch { expected, observed } => write!(
                f,
                "attestation time unit {} does not match descriptor time unit {}",
                observed.as_str(),
                expected.as_str()
            ),
            Self::MissingTrustAnchor { family } => write!(
                f,
                "external consensus family {} requires a pinned trust anchor",
                family.consensus_kind()
            ),
            Self::FamilyProfileMismatch { family, reason } => write!(
                f,
                "external family profile mismatch for {}: {reason}",
                family.consensus_kind()
            ),
            Self::TrustedPartyBackingRefused => {
                f.write_str("TrustedParty trust model cannot finalize an external domain commitment")
            }
            Self::SecurityBackingMismatch {
                consensus_kind,
                reason,
            } => write!(
                f,
                "external security backing mismatch for {consensus_kind}: {reason}"
            ),
        }
    }
}

impl std::error::Error for ExternalShapeError {}

impl ExternalVerifierFamily {
    /// Resolve a canonical `AdapterDescriptor::consensus_kind` string to its
    /// built-in verifier family.
    #[must_use]
    pub(crate) fn from_consensus_kind(kind: &str) -> Option<Self> {
        match kind {
            "aptos-jolteon-2chain-bft" => Some(Self::AptosJolteonBft),
            "auxpow-pop-merged-mining" => Some(Self::AuxPowPop),
            "babylon-btc-restaking-eots" => Some(Self::BabylonEots),
            "based-preconf-focil" => Some(Self::BasedPreconf),
            "nakamoto-pow" => Some(Self::BitcoinNakamotoPow),
            "bitvm2-pow-covenant" => Some(Self::BitVmCovenant),
            "casper-ffg-checkpoint" => Some(Self::CasperFfg),
            "chain-key-nidkg-threshold-bls" => Some(Self::ChainKeyNiDkg),
            "modular-das-nmt-2d" => Some(Self::CelestiaDas),
            "bullshark-round-dag-bft" => Some(Self::BullsharkDagBft),
            "gasper-pos" => Some(Self::EthereumGasperSync),
            "ghostdag-k-cluster-pow" => Some(Self::GhostdagPow),
            "heterogeneous-multiprover-2of3" => Some(Self::HeterogeneousMultiProver),
            "asynchronous-common-subset-bft" => Some(Self::HoneyBadgerBft),
            "hotstuff-chained-bft" => Some(Self::HotStuffChainedBft),
            "succinct-recursive-samasika-stark" => Some(Self::MinaSuccinctRecursive),
            "mysticeti-uncertified-dag" => Some(Self::MysticetiDag),
            "near-nightshade-doomslug-bft" => Some(Self::NearDoomslugBft),
            "nipopow-superblock" => Some(Self::NipopowSuperblock),
            "ouroboros-praos-with-mithril-stm" => Some(Self::OuroborosMithril),
            "pospace-hash-vdf" => Some(Self::PoSpaceVdf),
            "restaking-avs-eots" => Some(Self::RestakingAvs),
            "simplex-monadbft-2round" => Some(Self::SimplexBft),
            "solana-tower-bft" => Some(Self::SolanaTowerBft),
            "stark-state-diff-validity-rollup" => Some(Self::StarkValidityRollup),
            "federated-bft-scp" => Some(Self::StellarScp),
            "tendermint-bft" => Some(Self::TendermintBft),
            "ton-masterchain-catchain-bft" => Some(Self::TonCatchainBft),
            "zkvm-execution" => Some(Self::BudZkVmExecution),
            "polkadot-grandpa-bft" => Some(Self::PolkadotGrandpa),
            "avalanche-snowman-warp" => Some(Self::AvalancheWarp),
            _ => None,
        }
    }

    /// The wire class this family has earned (see [`WireClass`]).
    ///
    /// Only Ethereum's sync-committee adapter verifies real mainnet bytes
    /// with enough vectors in the tree to be classed `Network`; the vector
    /// count is pinned by a test.
    ///
    /// [`WireClass`]: crate::cross_domain::external::spec::WireClass
    #[must_use]
    const fn wire_class(self) -> crate::cross_domain::external::spec::WireClass {
        use crate::cross_domain::external::spec::WireClass;
        match self {
            Self::EthereumGasperSync => WireClass::Network,
            _ => WireClass::FamilyModel,
        }
    }

    /// The wire class label for a descriptor's `consensus_kind`; a kind that
    /// names no built-in family is a family model.
    #[must_use]
    pub(crate) fn wire_class_of_kind(kind: &str) -> crate::cross_domain::external::spec::WireClass {
        Self::from_consensus_kind(kind).map_or(
            crate::cross_domain::external::spec::WireClass::FamilyModel,
            Self::wire_class,
        )
    }

    /// Canonical `consensus_kind` string declared by this family's adapter.
    #[must_use]
    pub(crate) const fn consensus_kind(self) -> &'static str {
        match self {
            Self::AptosJolteonBft => "aptos-jolteon-2chain-bft",
            Self::AuxPowPop => "auxpow-pop-merged-mining",
            Self::BabylonEots => "babylon-btc-restaking-eots",
            Self::BasedPreconf => "based-preconf-focil",
            Self::BitcoinNakamotoPow => "nakamoto-pow",
            Self::BitVmCovenant => "bitvm2-pow-covenant",
            Self::CasperFfg => "casper-ffg-checkpoint",
            Self::ChainKeyNiDkg => "chain-key-nidkg-threshold-bls",
            Self::CelestiaDas => "modular-das-nmt-2d",
            Self::BullsharkDagBft => "bullshark-round-dag-bft",
            Self::EthereumGasperSync => "gasper-pos",
            Self::GhostdagPow => "ghostdag-k-cluster-pow",
            Self::HeterogeneousMultiProver => "heterogeneous-multiprover-2of3",
            Self::HoneyBadgerBft => "asynchronous-common-subset-bft",
            Self::HotStuffChainedBft => "hotstuff-chained-bft",
            Self::MinaSuccinctRecursive => "succinct-recursive-samasika-stark",
            Self::MysticetiDag => "mysticeti-uncertified-dag",
            Self::NearDoomslugBft => "near-nightshade-doomslug-bft",
            Self::NipopowSuperblock => "nipopow-superblock",
            Self::OuroborosMithril => "ouroboros-praos-with-mithril-stm",
            Self::PoSpaceVdf => "pospace-hash-vdf",
            Self::RestakingAvs => "restaking-avs-eots",
            Self::SimplexBft => "simplex-monadbft-2round",
            Self::SolanaTowerBft => "solana-tower-bft",
            Self::StarkValidityRollup => "stark-state-diff-validity-rollup",
            Self::StellarScp => "federated-bft-scp",
            Self::TendermintBft => "tendermint-bft",
            Self::TonCatchainBft => "ton-masterchain-catchain-bft",
            Self::BudZkVmExecution => "zkvm-execution",
            Self::PolkadotGrandpa => "polkadot-grandpa-bft",
            Self::AvalancheWarp => "avalanche-snowman-warp",
        }
    }

    /// Enforce that `descriptor` preserves this family's canonical finality
    /// kind, trust model, and time unit, and that a trust anchor is present.
    pub(crate) fn verify_descriptor(
        self,
        descriptor: &crate::cross_domain::external::spec::AdapterDescriptor,
        anchor_pinned: bool,
    ) -> Result<(), ExternalShapeError> {
        use crate::cross_domain::external::spec::{FinalityKind, TimeUnit, TrustModel};

        if !anchor_pinned {
            return Err(ExternalShapeError::MissingTrustAnchor { family: self });
        }
        if descriptor.consensus_kind != self.consensus_kind() {
            return Err(ExternalShapeError::FamilyProfileMismatch {
                family: self,
                reason: "descriptor consensus_kind does not match verifier family",
            });
        }
        if matches!(descriptor.trust_model, TrustModel::TrustedParty) {
            return Err(ExternalShapeError::FamilyProfileMismatch {
                family: self,
                reason: "built-in consensus family may never downgrade to TrustedParty",
            });
        }

        let valid_profile = match self {
            Self::BitcoinNakamotoPow | Self::BitVmCovenant | Self::GhostdagPow => {
                descriptor.finality_kind == FinalityKind::Probabilistic
                    && matches!(descriptor.trust_model, TrustModel::Trustless)
                    && descriptor.time_unit == TimeUnit::UnixSeconds
            }
            Self::NipopowSuperblock | Self::PoSpaceVdf => {
                descriptor.finality_kind == FinalityKind::Probabilistic
                    && matches!(descriptor.trust_model, TrustModel::Trustless)
                    && descriptor.time_unit == TimeUnit::Height
            }
            Self::AuxPowPop => {
                descriptor.time_unit == TimeUnit::Height
                    && ((descriptor.finality_kind == FinalityKind::Probabilistic
                        && matches!(descriptor.trust_model, TrustModel::Trustless))
                        || (descriptor.finality_kind == FinalityKind::EconomicFinality
                            && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })))
            }
            Self::BudZkVmExecution | Self::StarkValidityRollup | Self::MinaSuccinctRecursive => {
                descriptor.finality_kind == FinalityKind::Proven
                    && matches!(descriptor.trust_model, TrustModel::Trustless)
                    && descriptor.time_unit == TimeUnit::Height
            }
            Self::HeterogeneousMultiProver => {
                descriptor.finality_kind == FinalityKind::Proven
                    && matches!(descriptor.trust_model, TrustModel::Trustless)
                    && descriptor.time_unit == TimeUnit::UnixSeconds
            }
            Self::EthereumGasperSync => {
                descriptor.finality_kind == FinalityKind::ProtocolFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && matches!(descriptor.time_unit, TimeUnit::Slot | TimeUnit::Epoch)
            }
            Self::MysticetiDag | Self::PolkadotGrandpa => {
                descriptor.finality_kind == FinalityKind::ProtocolFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::Round
            }
            Self::HoneyBadgerBft => {
                descriptor.finality_kind == FinalityKind::ProtocolFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::Epoch
            }
            Self::TendermintBft | Self::AvalancheWarp => {
                descriptor.finality_kind == FinalityKind::ProtocolFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::UnixSeconds
            }
            Self::AptosJolteonBft
            | Self::ChainKeyNiDkg
            | Self::BullsharkDagBft
            | Self::HotStuffChainedBft
            | Self::NearDoomslugBft
            | Self::SimplexBft
            | Self::TonCatchainBft => {
                descriptor.finality_kind == FinalityKind::ProtocolFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::Height
            }
            Self::SolanaTowerBft | Self::StellarScp => {
                matches!(
                    descriptor.finality_kind,
                    FinalityKind::ProtocolFinality | FinalityKind::EconomicFinality
                ) && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::Height
            }
            Self::BasedPreconf | Self::CelestiaDas | Self::RestakingAvs => {
                descriptor.finality_kind == FinalityKind::EconomicFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::Height
            }
            Self::BabylonEots | Self::CasperFfg | Self::OuroborosMithril => {
                descriptor.finality_kind == FinalityKind::EconomicFinality
                    && matches!(descriptor.trust_model, TrustModel::HonestMajority { .. })
                    && descriptor.time_unit == TimeUnit::Epoch
            }
        };

        if !valid_profile {
            return Err(ExternalShapeError::FamilyProfileMismatch {
                family: self,
                reason: "descriptor finality_kind, trust_model, or time_unit violates canonical family profile",
            });
        }
        Ok(())
    }
}

impl FinalityProofShape {
    /// Derive the unified [`FinalityProofShape`] of a verified external
    /// attestation, failing closed on missing or degenerate security backing
    /// and descriptor/attestation time-unit drift.
    pub(crate) fn from_external_attestation(
        descriptor: &crate::cross_domain::external::spec::AdapterDescriptor,
        attestation: &crate::cross_domain::external::spec::FinalityAttestation,
    ) -> Result<Self, ExternalShapeError> {
        use crate::cross_domain::external::spec::{FinalityKind, SecurityBacking, TrustModel};

        if attestation.time_unit != descriptor.time_unit {
            return Err(ExternalShapeError::TimeUnitMismatch {
                expected: descriptor.time_unit,
                observed: attestation.time_unit,
            });
        }
        if matches!(descriptor.trust_model, TrustModel::TrustedParty) {
            return Err(ExternalShapeError::TrustedPartyBackingRefused);
        }

        let (quorum, trust_anchor) = match (&descriptor.trust_model, &attestation.security) {
            (_, SecurityBacking::None) => return Err(ExternalShapeError::EmptySecurityBacking),
            (
                _,
                SecurityBacking::SignatureSet {
                    signers,
                    required,
                    total_weight,
                    ..
                },
            ) => {
                if *required == 0 || *signers < *required || *total_weight == 0 {
                    return Err(ExternalShapeError::DegenerateSignatureQuorum {
                        signers: *signers,
                        required: *required,
                        total_weight: *total_weight,
                    });
                }
                (QuorumClass::StakeWeighted, TrustAnchor::RegisteredSet)
            }
            (_, SecurityBacking::Work { difficulty_bits }) => {
                if *difficulty_bits == 0 {
                    return Err(ExternalShapeError::ZeroWorkBacking);
                }
                (QuorumClass::WorkWeighted, TrustAnchor::TrustedCheckpoint)
            }
            (_, SecurityBacking::Zk { .. }) => {
                (QuorumClass::ProofCarrying, TrustAnchor::ProofCarrying)
            }
            (TrustModel::Trustless, SecurityBacking::Authority { .. }) => {
                return Err(ExternalShapeError::SecurityBackingMismatch {
                    consensus_kind: descriptor.consensus_kind.clone(),
                    reason:
                        "Trustless descriptor cannot finalize on permissioned Authority backing",
                });
            }
            (TrustModel::HonestMajority { .. }, SecurityBacking::Authority { count }) => {
                if *count == 0 {
                    return Err(ExternalShapeError::EmptyAuthoritySet);
                }
                (QuorumClass::AuthorityWeighted, TrustAnchor::RegisteredSet)
            }
            (TrustModel::TrustedParty, SecurityBacking::Authority { .. }) => {
                return Err(ExternalShapeError::TrustedPartyBackingRefused);
            }
        };

        if let Some(family) =
            ExternalVerifierFamily::from_consensus_kind(&descriptor.consensus_kind)
        {
            let allowed = match family {
                ExternalVerifierFamily::StarkValidityRollup
                | ExternalVerifierFamily::MinaSuccinctRecursive
                | ExternalVerifierFamily::BudZkVmExecution => {
                    matches!(attestation.security, SecurityBacking::Zk { .. })
                }
                ExternalVerifierFamily::HeterogeneousMultiProver => matches!(
                    attestation.security,
                    SecurityBacking::Zk { .. } | SecurityBacking::SignatureSet { .. }
                ),
                ExternalVerifierFamily::BitcoinNakamotoPow
                | ExternalVerifierFamily::BitVmCovenant
                | ExternalVerifierFamily::GhostdagPow
                | ExternalVerifierFamily::NipopowSuperblock => {
                    matches!(attestation.security, SecurityBacking::Work { .. })
                }
                ExternalVerifierFamily::AuxPowPop | ExternalVerifierFamily::PoSpaceVdf => matches!(
                    attestation.security,
                    SecurityBacking::Work { .. } | SecurityBacking::SignatureSet { .. }
                ),
                ExternalVerifierFamily::AptosJolteonBft
                | ExternalVerifierFamily::BabylonEots
                | ExternalVerifierFamily::BasedPreconf
                | ExternalVerifierFamily::CasperFfg
                | ExternalVerifierFamily::ChainKeyNiDkg
                | ExternalVerifierFamily::CelestiaDas
                | ExternalVerifierFamily::BullsharkDagBft
                | ExternalVerifierFamily::EthereumGasperSync
                | ExternalVerifierFamily::HoneyBadgerBft
                | ExternalVerifierFamily::HotStuffChainedBft
                | ExternalVerifierFamily::MysticetiDag
                | ExternalVerifierFamily::NearDoomslugBft
                | ExternalVerifierFamily::OuroborosMithril
                | ExternalVerifierFamily::RestakingAvs
                | ExternalVerifierFamily::SimplexBft
                | ExternalVerifierFamily::SolanaTowerBft
                | ExternalVerifierFamily::StellarScp
                | ExternalVerifierFamily::TendermintBft
                | ExternalVerifierFamily::TonCatchainBft
                | ExternalVerifierFamily::PolkadotGrandpa
                | ExternalVerifierFamily::AvalancheWarp => {
                    matches!(attestation.security, SecurityBacking::SignatureSet { .. })
                }
            };
            if !allowed {
                return Err(ExternalShapeError::SecurityBackingMismatch {
                    consensus_kind: descriptor.consensus_kind.clone(),
                    reason: "attestation SecurityBacking violates canonical verifier family",
                });
            }
        } else {
            let kind_allowed = match descriptor.finality_kind {
                FinalityKind::Proven => matches!(
                    attestation.security,
                    SecurityBacking::Zk { .. } | SecurityBacking::SignatureSet { .. }
                ),
                FinalityKind::Probabilistic => matches!(
                    attestation.security,
                    SecurityBacking::Work { .. } | SecurityBacking::SignatureSet { .. }
                ),
                FinalityKind::ProtocolFinality | FinalityKind::EconomicFinality => {
                    !matches!(attestation.security, SecurityBacking::Work { .. })
                }
            };
            if !kind_allowed {
                return Err(ExternalShapeError::SecurityBackingMismatch {
                    consensus_kind: descriptor.consensus_kind.clone(),
                    reason: "attestation SecurityBacking contradicts descriptor FinalityKind",
                });
            }
        }

        let depth = match descriptor.finality_kind {
            FinalityKind::Probabilistic => DepthClass::Confirmations,
            FinalityKind::Proven => DepthClass::ProofDelay,
            FinalityKind::ProtocolFinality | FinalityKind::EconomicFinality => {
                DepthClass::SingleBlock
            }
        };

        let mut binds = BINDS_HEIGHT | BINDS_STATE_ROOT | BINDS_TIMESTAMP;
        if attestation.attested_block_hash.is_some() {
            binds |= BINDS_BLOCK_HASH;
        }
        if attestation.attested_tx_root.is_some() {
            binds |= BINDS_TX_ROOT;
        }
        if attestation.attested_event_root.is_some() {
            binds |= BINDS_EVENT_ROOT;
        }

        Ok(Self {
            binds,
            quorum,
            trust_anchor,
            depth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::finality::{FinalityCert, ValidatorEntry, ValidatorSetSnapshot};
    use crate::core::address::Address;
    use crate::domain::finality_adapter::{FinalityError, FinalityProof, FinalityStatus};
    use crate::domain::types::{ConsensusKind, Hash32};

    const ZERO: Hash32 = [0u8; 32];

    fn cert(height: u64) -> FinalityCert {
        FinalityCert {
            epoch: 1,
            checkpoint_height: height,
            checkpoint_hash: hex::encode([1u8; 32]),
            chain_id: 1,
            agg_sig_bls: Vec::new(),
            bitmap: Vec::new(),
            set_hash: hex::encode([2u8; 32]),
            seat_table_version: 0,
        }
    }

    fn snapshot() -> ValidatorSetSnapshot {
        ValidatorSetSnapshot {
            epoch: 1,
            validators: vec![ValidatorEntry {
                address: Address::from([3u8; 32]),
                stake: 1,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: Vec::new(),
            }],
            set_hash: hex::encode([2u8; 32]),
            total_stake: 1,
        }
    }

    const EVERY_FIELD: u32 = BINDS_HEIGHT
        | BINDS_PARENT_HASH
        | BINDS_BLOCK_HASH
        | BINDS_STATE_ROOT
        | BINDS_TX_ROOT
        | BINDS_EVENT_ROOT
        | BINDS_TIMESTAMP;

    /// One proof of every variant with the fields it binds.
    fn one_of_each() -> Vec<(FinalityProof, u32)> {
        vec![
            (
                FinalityProof::PoS {
                    cert: cert(9),
                    validator_snapshot: snapshot(),
                },
                BINDS_HEIGHT | BINDS_BLOCK_HASH,
            ),
            (
                FinalityProof::PoA {
                    authorities: vec![Address::from([3u8; 32])],
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::Bft {
                    round: 1,
                    commit_hash: ZERO,
                    cert: cert(9),
                    validator_snapshot: snapshot(),
                },
                BINDS_HEIGHT | BINDS_BLOCK_HASH,
            ),
            (
                FinalityProof::Zk {
                    domain_id: 1,
                    target_height: 2,
                    final_state_root: ZERO,
                },
                BINDS_HEIGHT | BINDS_STATE_ROOT,
            ),
            (
                FinalityProof::Dag {
                    round: 1,
                    anchor: ZERO,
                    parent_anchor: ZERO,
                    authorities: vec![Address::from([3u8; 32])],
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::Poh {
                    chain: Vec::new(),
                    authorities: vec![Address::from([3u8; 32])],
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::Pospace {
                    prover: Address::from([3u8; 32]),
                    plot_id: ZERO,
                    quality_bits: 1,
                    prover_signature: Vec::new(),
                    authorities: vec![Address::from([3u8; 32])],
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::PoWHeaderChain {
                    headers: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::BitcoinSpv {
                    headers: Vec::new(),
                },
                // The header commits to its timestamp as well: the adapter
                // refuses one that moves backwards, one too far in the future,
                // and one older than the policy's max age, and it attests the
                // last header's timestamp as `finalized_at`.
                BINDS_HEIGHT
                    | BINDS_PARENT_HASH
                    | BINDS_BLOCK_HASH
                    | BINDS_TX_ROOT
                    | BINDS_TIMESTAMP,
            ),
            (
                FinalityProof::AggregatedProg {
                    program_hash: ZERO,
                    prev_height: 1,
                    prev_state_root: ZERO,
                    claim_digest: ZERO,
                },
                // The guest recomputes `output_hash` over the whole commitment
                // inside `BudAir`, so the proof binds every field a header
                // chain does.
                EVERY_FIELD,
            ),
            (
                FinalityProof::DagPq {
                    round: 1,
                    anchor: ZERO,
                    parent_anchor: ZERO,
                    authorities: Vec::new(),
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::PohPq {
                    chain: Vec::new(),
                    authorities: Vec::new(),
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::PospacePq {
                    prover: Address::from([3u8; 32]),
                    plot_id: ZERO,
                    quality_bits: 1,
                    prover_signature: Vec::new(),
                    authorities: Vec::new(),
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (
                FinalityProof::PoSPq {
                    cert: cert(9),
                    validator_snapshot: snapshot(),
                    lanes: Vec::new(),
                },
                BINDS_HEIGHT | BINDS_BLOCK_HASH,
            ),
            (
                FinalityProof::BftPq {
                    round: 1,
                    commit_hash: ZERO,
                    cert: cert(9),
                    validator_snapshot: snapshot(),
                    lanes: Vec::new(),
                },
                BINDS_HEIGHT | BINDS_BLOCK_HASH,
            ),
            (
                FinalityProof::PoAPq {
                    authorities: Vec::new(),
                    signatures: Vec::new(),
                },
                EVERY_FIELD,
            ),
            (FinalityProof::Raw(Vec::new()), 0),
        ]
    }

    /// The name of a variant. No arm stands for the rest: a new variant does
    /// not compile until it has a row here and in the matrix below.
    const fn variant(proof: &FinalityProof) -> &'static str {
        match proof {
            FinalityProof::PoS { .. } => "PoS",
            FinalityProof::PoA { .. } => "PoA",
            FinalityProof::Bft { .. } => "Bft",
            FinalityProof::Zk { .. } => "Zk",
            FinalityProof::Raw(_) => "Raw",
            FinalityProof::PoWHeaderChain { .. } => "PoWHeaderChain",
            FinalityProof::PoSPq { .. } => "PoSPq",
            FinalityProof::PoAPq { .. } => "PoAPq",
            FinalityProof::BftPq { .. } => "BftPq",
            FinalityProof::BitcoinSpv { .. } => "BitcoinSpv",
            FinalityProof::Dag { .. } => "Dag",
            FinalityProof::Poh { .. } => "Poh",
            FinalityProof::Pospace { .. } => "Pospace",
            FinalityProof::DagPq { .. } => "DagPq",
            FinalityProof::PohPq { .. } => "PohPq",
            FinalityProof::PospacePq { .. } => "PospacePq",
            FinalityProof::AggregatedProg { .. } => "AggregatedProg",
        }
    }

    /// Every variant's shape must agree with the message its adapter verifies.
    #[test]
    fn every_variant_declares_the_fields_its_adapter_binds() {
        let cases = one_of_each();
        let names: std::collections::BTreeSet<_> =
            cases.iter().map(|(proof, _)| variant(proof)).collect();
        assert_eq!((names.len(), cases.len()), (17, 17), "one of each");
        for (proof, expected) in cases {
            assert_eq!(proof.shape().binds, expected, "{proof:?}");
        }
        assert_external_verifier_families_and_attestation_shapes();
    }

    /// Kind by proof: a domain takes the proofs of its own family and no
    /// other. The proofs here are empty, so none finalizes; what is asked is
    /// why. A foreign one is turned away for what it is, before anything in
    /// it is read, and an own one is not.
    #[test]
    fn a_domain_of_each_kind_turns_every_foreign_proof_away_for_its_family() {
        let rows: [(ConsensusKind, bool, &[&str]); 11] = [
            (ConsensusKind::PoW, false, &["PoWHeaderChain"]),
            (ConsensusKind::PoW, true, &["BitcoinSpv"]),
            (ConsensusKind::PoS, false, &["PoS", "PoSPq"]),
            (ConsensusKind::PoA, false, &["PoA", "PoAPq"]),
            (ConsensusKind::Bft, false, &["Bft", "BftPq"]),
            (ConsensusKind::Zk, false, &["Zk"]),
            (ConsensusKind::Dag, false, &["Bft", "BftPq", "Dag", "DagPq"]),
            (
                ConsensusKind::Poh,
                false,
                &["PoS", "PoSPq", "Bft", "BftPq", "Poh", "PohPq"],
            ),
            (
                ConsensusKind::Pospace,
                false,
                &["PoA", "PoAPq", "Bft", "BftPq", "Pospace", "PospacePq"],
            ),
            (
                ConsensusKind::AiInference,
                false,
                &["PoA", "PoAPq", "PoS", "Bft"],
            ),
            (ConsensusKind::Custom("external".into()), false, &["Raw"]),
        ];
        let registry = crate::core::account::AccountState::new().scheme_registry;
        for (kind, spv, own) in rows {
            let Some(adapter) = crate::security::fuzz_entry::in_tree_adapter(&kind, spv) else {
                assert_eq!(own, ["Raw"], "{kind:?}");
                continue;
            };
            let domain =
                crate::domain::plugin::default_domain(40, kind, 4_000, adapter.adapter_name(), 1);
            let commitment = commitment_of(&domain);
            for (proof, _) in one_of_each() {
                let name = variant(&proof);
                let verdict = if domain.kind == ConsensusKind::Zk {
                    crate::domain::finality_adapter::ZkFinalityAdapter.verify_finality_with_claim(
                        &domain,
                        &commitment,
                        &proof,
                        Some(commitment.state_root),
                    )
                } else {
                    adapter.verify_finality_in(&registry, &domain, &commitment, &proof)
                };
                let reason = match verdict {
                    Ok(FinalityStatus::Rejected(reason)) | Err(FinalityError(reason)) => reason,
                    other => panic!(
                        "{} took an empty {name}: {other:?}",
                        domain.finality_adapter
                    ),
                };
                let foreign = ["Expected ", "Unsupported ", "raw bytes are refused"]
                    .iter()
                    .any(|words| reason.contains(words));
                assert_eq!(
                    foreign,
                    !own.contains(&name),
                    "{} and {name}: {reason}",
                    domain.finality_adapter
                );
            }
        }
    }

    /// A commitment whose block hash answers the slot or plot equation of its
    /// kind, so the adapter gets as far as the proof.
    fn commitment_of(domain: &crate::domain::ConsensusDomain) -> crate::domain::DomainCommitment {
        crate::domain::DomainCommitment {
            domain_id: domain.id,
            domain_height: 9,
            domain_block_hash: match domain.kind {
                ConsensusKind::Poh => crate::consensus::poh::commitment_digest(
                    &[7u8; 32],
                    9,
                    crate::consensus::poh::PohConfig::default().hashes_per_slot,
                ),
                ConsensusKind::Pospace => {
                    crate::consensus::pospace::commitment_plot_response(&[7u8; 32], 9, &[2u8; 32])
                }
                _ => [1u8; 32],
            },
            parent_domain_block_hash: [7u8; 32],
            state_root: [2u8; 32],
            tx_root: [3u8; 32],
            event_root: [4u8; 32],
            finality_proof_hash: [5u8; 32],
            consensus_kind: domain.kind.clone(),
            validator_set_hash: domain.validator_set_hash,
            timestamp_ms: 123,
            sequence: 0,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        }
    }

    fn assert_external_verifier_families_and_attestation_shapes() {
        use crate::cross_domain::external::spec::{
            AdapterDescriptor, AdapterId, DomainKey, FinalityAttestation, FinalityKind,
            SecurityBacking, TimeUnit, TrustModel,
        };
        use crate::crypto::facts::ObservedScheme;
        use crate::crypto::scheme::SchemeId;
        use std::collections::BTreeSet;

        let majority = TrustModel::HonestMajority { set_size: 4 };
        let canonical_profiles = [
            (
                ExternalVerifierFamily::AptosJolteonBft,
                "aptos-jolteon-2chain-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::AuxPowPop,
                "auxpow-pop-merged-mining",
                FinalityKind::Probabilistic,
                TrustModel::Trustless,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::BabylonEots,
                "babylon-btc-restaking-eots",
                FinalityKind::EconomicFinality,
                majority,
                TimeUnit::Epoch,
            ),
            (
                ExternalVerifierFamily::BasedPreconf,
                "based-preconf-focil",
                FinalityKind::EconomicFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::BitcoinNakamotoPow,
                "nakamoto-pow",
                FinalityKind::Probabilistic,
                TrustModel::Trustless,
                TimeUnit::UnixSeconds,
            ),
            (
                ExternalVerifierFamily::BitVmCovenant,
                "bitvm2-pow-covenant",
                FinalityKind::Probabilistic,
                TrustModel::Trustless,
                TimeUnit::UnixSeconds,
            ),
            (
                ExternalVerifierFamily::CasperFfg,
                "casper-ffg-checkpoint",
                FinalityKind::EconomicFinality,
                majority,
                TimeUnit::Epoch,
            ),
            (
                ExternalVerifierFamily::ChainKeyNiDkg,
                "chain-key-nidkg-threshold-bls",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::CelestiaDas,
                "modular-das-nmt-2d",
                FinalityKind::EconomicFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::BullsharkDagBft,
                "bullshark-round-dag-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::EthereumGasperSync,
                "gasper-pos",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Slot,
            ),
            (
                ExternalVerifierFamily::GhostdagPow,
                "ghostdag-k-cluster-pow",
                FinalityKind::Probabilistic,
                TrustModel::Trustless,
                TimeUnit::UnixSeconds,
            ),
            (
                ExternalVerifierFamily::HeterogeneousMultiProver,
                "heterogeneous-multiprover-2of3",
                FinalityKind::Proven,
                TrustModel::Trustless,
                TimeUnit::UnixSeconds,
            ),
            (
                ExternalVerifierFamily::HoneyBadgerBft,
                "asynchronous-common-subset-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Epoch,
            ),
            (
                ExternalVerifierFamily::HotStuffChainedBft,
                "hotstuff-chained-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::MinaSuccinctRecursive,
                "succinct-recursive-samasika-stark",
                FinalityKind::Proven,
                TrustModel::Trustless,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::MysticetiDag,
                "mysticeti-uncertified-dag",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Round,
            ),
            (
                ExternalVerifierFamily::NearDoomslugBft,
                "near-nightshade-doomslug-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::NipopowSuperblock,
                "nipopow-superblock",
                FinalityKind::Probabilistic,
                TrustModel::Trustless,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::OuroborosMithril,
                "ouroboros-praos-with-mithril-stm",
                FinalityKind::EconomicFinality,
                TrustModel::HonestMajority { set_size: 0 },
                TimeUnit::Epoch,
            ),
            (
                ExternalVerifierFamily::PoSpaceVdf,
                "pospace-hash-vdf",
                FinalityKind::Probabilistic,
                TrustModel::Trustless,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::RestakingAvs,
                "restaking-avs-eots",
                FinalityKind::EconomicFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::SimplexBft,
                "simplex-monadbft-2round",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::SolanaTowerBft,
                "solana-tower-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::StarkValidityRollup,
                "stark-state-diff-validity-rollup",
                FinalityKind::Proven,
                TrustModel::Trustless,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::StellarScp,
                "federated-bft-scp",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::TendermintBft,
                "tendermint-bft",
                FinalityKind::ProtocolFinality,
                TrustModel::HonestMajority { set_size: 0 },
                TimeUnit::UnixSeconds,
            ),
            (
                ExternalVerifierFamily::TonCatchainBft,
                "ton-masterchain-catchain-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::BudZkVmExecution,
                "zkvm-execution",
                FinalityKind::Proven,
                TrustModel::Trustless,
                TimeUnit::Height,
            ),
            (
                ExternalVerifierFamily::PolkadotGrandpa,
                "polkadot-grandpa-bft",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::Round,
            ),
            (
                ExternalVerifierFamily::AvalancheWarp,
                "avalanche-snowman-warp",
                FinalityKind::ProtocolFinality,
                majority,
                TimeUnit::UnixSeconds,
            ),
        ];

        assert_eq!(canonical_profiles.len(), 31);
        let mut tags = BTreeSet::new();
        for (family, kind, finality_kind, trust_model, time_unit) in canonical_profiles {
            assert!(tags.insert(family as u8), "duplicate tag for {kind}");
            assert_eq!(family.consensus_kind(), kind);
            assert_eq!(
                ExternalVerifierFamily::from_consensus_kind(kind),
                Some(family)
            );

            let adapter_id = AdapterId::from_name(kind);
            let descriptor = AdapterDescriptor {
                id: adapter_id,
                name: kind.to_string(),
                adapter_version: 1,
                accepted_evidence_versions: vec![1],
                consensus_kind: kind.to_string(),
                finality_kind,
                required_depth: 1,
                time_unit,
                trust_model,
            };
            assert_eq!(family.verify_descriptor(&descriptor, true), Ok(()));
            assert_eq!(
                family.verify_descriptor(&descriptor, false),
                Err(ExternalShapeError::MissingTrustAnchor { family })
            );

            let mut downgraded = descriptor.clone();
            downgraded.trust_model = TrustModel::TrustedParty;
            assert!(matches!(
                family.verify_descriptor(&downgraded, true),
                Err(ExternalShapeError::FamilyProfileMismatch { .. })
            ));

            let (canonical_security, expected_quorum, expected_anchor) = match family {
                ExternalVerifierFamily::StarkValidityRollup
                | ExternalVerifierFamily::MinaSuccinctRecursive
                | ExternalVerifierFamily::BudZkVmExecution
                | ExternalVerifierFamily::HeterogeneousMultiProver => (
                    SecurityBacking::Zk {
                        system: crate::cross_domain::external::spec::ProofSystem::BudlumZkVm,
                        public_inputs_digest: [0x55; 32],
                    },
                    QuorumClass::ProofCarrying,
                    TrustAnchor::ProofCarrying,
                ),
                ExternalVerifierFamily::BitcoinNakamotoPow
                | ExternalVerifierFamily::BitVmCovenant
                | ExternalVerifierFamily::GhostdagPow
                | ExternalVerifierFamily::NipopowSuperblock
                | ExternalVerifierFamily::AuxPowPop
                | ExternalVerifierFamily::PoSpaceVdf => (
                    SecurityBacking::Work {
                        difficulty_bits: 80,
                    },
                    QuorumClass::WorkWeighted,
                    TrustAnchor::TrustedCheckpoint,
                ),
                _ => (
                    SecurityBacking::SignatureSet {
                        scheme: ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG),
                        signers: 4,
                        required: 3,
                        total_weight: 100,
                        slashable: true,
                    },
                    QuorumClass::StakeWeighted,
                    TrustAnchor::RegisteredSet,
                ),
            };

            let attestation = FinalityAttestation {
                adapter: adapter_id,
                domain: DomainKey::from_parts(&adapter_id, "mainnet"),
                height: 42,
                state_root: [0x11; 32],
                attested_block_hash: Some([0x22; 32]),
                attested_event_root: None,
                attested_tx_root: Some([0x33; 32]),
                finalized_at: 100,
                time_unit,
                security: canonical_security,
                evidence_digest: [0x44; 32],
                adapter_version: 1,
                evidence_version: 1,
            };
            let shape =
                FinalityProofShape::from_external_attestation(&descriptor, &attestation).unwrap();
            assert_eq!(
                shape.binds,
                BINDS_HEIGHT
                    | BINDS_STATE_ROOT
                    | BINDS_TIMESTAMP
                    | BINDS_BLOCK_HASH
                    | BINDS_TX_ROOT
            );
            assert_eq!(shape.quorum, expected_quorum);
            assert_eq!(shape.trust_anchor, expected_anchor);

            let mut authority_downgrade = attestation.clone();
            authority_downgrade.security = SecurityBacking::Authority { count: 3 };
            assert!(
                matches!(
                    FinalityProofShape::from_external_attestation(
                        &descriptor,
                        &authority_downgrade
                    ),
                    Err(ExternalShapeError::SecurityBackingMismatch { .. })
                ),
                "built-in family {kind} must refuse Authority security backing"
            );
        }
        assert_eq!(
            ExternalVerifierFamily::from_consensus_kind("fixture-consensus"),
            None
        );
    }

    /// The two work-weighted families are the only ones that need a checkpoint
    /// the caller already trusts rather than a set the domain registered.
    #[test]
    fn work_weighted_families_anchor_on_a_checkpoint() {
        for proof in [
            FinalityProof::PoWHeaderChain {
                headers: Vec::new(),
            },
            FinalityProof::BitcoinSpv {
                headers: Vec::new(),
            },
        ] {
            let shape = proof.shape();
            assert_eq!(shape.quorum, QuorumClass::WorkWeighted);
            assert_eq!(shape.trust_anchor, TrustAnchor::TrustedCheckpoint);
            assert_eq!(shape.depth, DepthClass::Confirmations);
        }
    }

    /// A shape with no bounds reports no fields, not a panic.
    #[test]
    fn raw_shape_binds_nothing() {
        let shape = FinalityProof::Raw(Vec::new()).shape();
        assert_eq!(shape.binds, 0);
        assert_eq!(shape.quorum, QuorumClass::ProofCarrying);
        assert_eq!(shape.trust_anchor, TrustAnchor::ProofCarrying);
        assert_eq!(shape.depth, DepthClass::ProofDelay);
    }

    #[test]
    fn external_attestation_refuses_trusted_party_and_mismatched_family_backing() {
        use crate::cross_domain::external::spec::{
            AdapterDescriptor, AdapterId, DomainKey, FinalityAttestation, FinalityKind,
            SecurityBacking, TimeUnit, TrustModel,
        };
        use crate::crypto::facts::ObservedScheme;
        use crate::crypto::scheme::SchemeId;

        let id = AdapterId::from_name("shape-cross-check");
        let make_att = |time_unit: TimeUnit, security: SecurityBacking| FinalityAttestation {
            adapter: id,
            domain: DomainKey::from_parts(&id, "mainnet"),
            height: 10,
            state_root: [0x11; 32],
            attested_block_hash: Some([0x22; 32]),
            attested_event_root: None,
            attested_tx_root: None,
            finalized_at: 10,
            time_unit,
            security,
            evidence_digest: [0x33; 32],
            adapter_version: 1,
            evidence_version: 1,
        };

        let trusted_party = AdapterDescriptor {
            id,
            name: "tp".to_string(),
            adapter_version: 1,
            accepted_evidence_versions: vec![1],
            consensus_kind: "custom-tp".to_string(),
            finality_kind: FinalityKind::ProtocolFinality,
            required_depth: 0,
            time_unit: TimeUnit::Height,
            trust_model: TrustModel::TrustedParty,
        };
        assert_eq!(
            FinalityProofShape::from_external_attestation(
                &trusted_party,
                &make_att(TimeUnit::Height, SecurityBacking::Authority { count: 1 }),
            ),
            Err(ExternalShapeError::TrustedPartyBackingRefused)
        );

        let pow_desc = AdapterDescriptor {
            id,
            name: "pow".to_string(),
            adapter_version: 1,
            accepted_evidence_versions: vec![1],
            consensus_kind: "nakamoto-pow".to_string(),
            finality_kind: FinalityKind::Probabilistic,
            required_depth: 6,
            time_unit: TimeUnit::UnixSeconds,
            trust_model: TrustModel::Trustless,
        };
        assert!(matches!(
            FinalityProofShape::from_external_attestation(
                &pow_desc,
                &make_att(
                    TimeUnit::UnixSeconds,
                    SecurityBacking::SignatureSet {
                        scheme: ObservedScheme::Scheme(SchemeId::ED25519),
                        signers: 3,
                        required: 2,
                        total_weight: 3,
                        slashable: true,
                    },
                ),
            ),
            Err(ExternalShapeError::SecurityBackingMismatch { .. })
        ));
    }

    /// Where a `Network` family's real mainnet vectors live, relative to the
    /// repository root, and the file-name fragment that marks one vector.
    fn network_vectors(family: ExternalVerifierFamily) -> Option<(&'static str, &'static str)> {
        match family {
            ExternalVerifierFamily::EthereumGasperSync => {
                Some(("tests/vectors/ethereum", "finality-update"))
            }
            _ => None,
        }
    }

    fn all_families() -> [ExternalVerifierFamily; 31] {
        use ExternalVerifierFamily as F;
        [
            F::AptosJolteonBft,
            F::AuxPowPop,
            F::BabylonEots,
            F::BasedPreconf,
            F::BitcoinNakamotoPow,
            F::BitVmCovenant,
            F::CasperFfg,
            F::ChainKeyNiDkg,
            F::CelestiaDas,
            F::BullsharkDagBft,
            F::EthereumGasperSync,
            F::GhostdagPow,
            F::HeterogeneousMultiProver,
            F::HoneyBadgerBft,
            F::HotStuffChainedBft,
            F::MinaSuccinctRecursive,
            F::MysticetiDag,
            F::NearDoomslugBft,
            F::NipopowSuperblock,
            F::OuroborosMithril,
            F::PoSpaceVdf,
            F::RestakingAvs,
            F::SimplexBft,
            F::SolanaTowerBft,
            F::StarkValidityRollup,
            F::StellarScp,
            F::TendermintBft,
            F::TonCatchainBft,
            F::BudZkVmExecution,
            F::PolkadotGrandpa,
            F::AvalancheWarp,
        ]
    }

    /// The two hand-written matches between a family and its `consensus_kind`
    /// must stay one bijection: a family added in one direction only would
    /// make `from_consensus_kind(consensus_kind())` return `None`, and the
    /// bridge would silently refuse every attestation of that family.
    #[test]
    fn consensus_kinds_and_families_are_one_bijection() {
        use ExternalVerifierFamily as F;
        let families = all_families();
        let mut kinds = std::collections::BTreeSet::new();
        let mut discriminants = std::collections::BTreeSet::new();
        for family in families {
            let kind = family.consensus_kind();
            assert_eq!(F::from_consensus_kind(kind), Some(family), "{kind}");
            assert!(kinds.insert(kind), "{kind} names two families");
            assert!(discriminants.insert(family as u8), "{kind}");
        }
        assert_eq!(F::from_consensus_kind("not-a-family"), None);
    }

    /// A family is classed `Network` only with at least three real mainnet
    /// vectors in its vector directory; every other family is a family model,
    /// and an unknown kind is never `Network`.
    #[test]
    fn network_wire_class_requires_three_mainnet_vectors() {
        use crate::cross_domain::external::spec::WireClass;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut network = 0usize;
        for family in all_families() {
            match (family.wire_class(), network_vectors(family)) {
                (WireClass::Network, Some((dir, marker))) => {
                    network += 1;
                    let count = std::fs::read_dir(root.join(dir))
                        .unwrap_or_else(|e| panic!("{dir}: {e}"))
                        .filter_map(Result::ok)
                        .filter(|entry| entry.file_name().to_string_lossy().contains(marker))
                        .count();
                    assert!(
                        count >= WireClass::NETWORK_MIN_VECTORS,
                        "{} is classed network with {count} vectors",
                        family.consensus_kind()
                    );
                }
                (WireClass::FamilyModel, None) => {}
                (class, vectors) => panic!(
                    "{}: wire class {class:?} disagrees with vectors {vectors:?}",
                    family.consensus_kind()
                ),
            }
            assert_eq!(
                ExternalVerifierFamily::wire_class_of_kind(family.consensus_kind()),
                family.wire_class()
            );
        }
        assert_eq!(
            network, 1,
            "only Ethereum holds three mainnet vectors today"
        );
        assert_eq!(
            ExternalVerifierFamily::wire_class_of_kind("not-a-family"),
            WireClass::FamilyModel
        );
        assert_eq!(WireClass::Network.as_str(), "network");
        assert_eq!(WireClass::FamilyModel.as_str(), "family-model");
    }
}
