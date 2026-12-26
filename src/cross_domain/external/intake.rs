//! The production intake: where the external-domain framework stops being a
//! specification and starts being consulted.
//!
//! # What this module is, and what it deliberately is not
//!
//! Everything under `cross_domain::external` was written spec-first: the
//! registry, admission, versioning, prover economics and the two concrete
//! adapters were fully tested but reachable only from their own tests. The
//! module docs in `mod.rs` said so out loud and named the two consensus
//! decisions that wiring would require:
//!
//! 1. **Where the registry lives in consensus state.** Answered here: it is
//!    `AccountState::settlement.external_intake`, written only by the
//!    `ExternalDomain` transaction door (`external_tx.rs`), carried in the
//!    state snapshot, folded into the state root, and clocked at block end
//!    (`on_block_committed` from the block-effects transition). It used to
//!    be a field on `Blockchain`, written by operator RPCs and persisted
//!    beside the chain, which no block root covered.
//! 2. **How an attestation becomes a `GlobalBlockHeader` commitment.**
//!    Answered here: it does not get a new header field. An accepted
//!    attestation is stored in the registry; the registry is part of the
//!    node's replayable state and its digest is folded by
//!    [`IntakeState::state_digest`], which the RPC surface exposes so any
//!    consumer can compare two nodes. Minting a new header root for a
//!    subsystem with no live domains would commit every chain to bytes that
//!    are `None` forever on most of them; the header gains a root when the
//!    first real external domain goes live and the fold is battle-read. That
//!    is a smaller promise than a header field, and it is labelled as such.
//!
//! The dispatcher below is the single place production code constructs
//! adapters. It is deliberately an enum, not a `Box<dyn>` registry: which
//! adapter implementations exist in this binary is a compile-time fact, and
//! evidence must never be able to select an implementation the operator did
//! not choose to build.

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::external::bitcoin_spv::{BitcoinSpvAdapter, PinnedBitcoinAnchor};
use crate::cross_domain::external::ethereum::{BlsVerifier, EthereumSyncAdapter};
use crate::cross_domain::external::intake_guard::{IntakeGuard, IntakeGuardError};
use crate::cross_domain::external::intake_quorum::{
    QuorumRounds, RoundEntry, RoundError, RoundKey, RoundState,
};
use crate::cross_domain::external::prover::{
    honesty_is_cheaper_across_the_range, ChallengeReward, DomainEconomics, ProverFee,
};
use crate::cross_domain::external::quorum::{
    DisputeBehavior, LowParticipantsBehavior, QuorumPolicy,
};
use crate::cross_domain::external::registry::{ExternalDomainRegistry, RegistryError};
use crate::cross_domain::external::selftest::{admit, admit_observed, AdmissionReport};
use crate::cross_domain::external::spec::{
    AdapterDescriptor, DomainKey, ExternalFinalityAdapter, FinalityAttestation,
    RawConsensusEvidence, SecurityBacking, TimeUnit, VerificationPolicy,
};
use crate::cross_domain::external::tendermint::TendermintFinalityAdapter;
use crate::cross_domain::external::versioning::VersionPolicy;
use crate::cross_domain::external::zkvm_proof::ZkVmFinalityAdapter;
use serde::{Deserialize, Serialize};

/// The production pairing check behind [`BlsVerifier`], on the node's own
/// `bls12_381` primitives (`chain::finality::hash_to_g2`, Ethereum's G2
/// signature DST). Fast-aggregate form: the adapter hands over the aggregate
/// public key and the aggregate signature it parsed from the update, and this
/// verifies `e(agg_pk, H(root)) == e(g1_gen, sig)` with full subgroup checks
/// on both points - the same discipline as `verify_sync_aggregate` in
/// `cross_domain::evm::sync_committee`, without recomputing the aggregation
/// (the committee membership question belongs to the adapter's layout, not to
/// the pairing).
/// WIRING: External beacon light-client pairing verifier (`object_layer` and `ethereum` intake).
pub(crate) struct PairingBls;

impl BlsVerifier for PairingBls {
    fn verify_aggregate(
        &self,
        signing_root: &[u8; 32],
        aggregate_pubkey: &[u8],
        signature: &[u8],
        participants: u64,
    ) -> Result<(), String> {
        use bls12_381::{G1Affine, G2Affine};

        if participants == 0 {
            return Err("an aggregate with zero signers proves nothing".to_string());
        }
        // The layout carries 96 bytes for the aggregate key; a 48-byte
        // compressed G1 point arrives zero-padded on the right. Both shapes
        // are accepted explicitly; anything else is refused by name.
        let pk_bytes: [u8; 48] = match aggregate_pubkey.len() {
            48 => aggregate_pubkey
                .try_into()
                .map_err(|_| "aggregate pubkey slice conversion failed".to_string())?,
            96 => {
                let padding = aggregate_pubkey.get(48..).unwrap_or(&[]);
                if padding.len() != 48 || padding.iter().any(|b| *b != 0) {
                    return Err(
                        "a 96-byte aggregate pubkey must be a zero-padded compressed G1 point"
                            .to_string(),
                    );
                }
                aggregate_pubkey
                    .get(..48)
                    .ok_or_else(|| "aggregate pubkey slice conversion failed".to_string())?
                    .try_into()
                    .map_err(|_| "aggregate pubkey slice conversion failed".to_string())?
            }
            n => return Err(format!("aggregate pubkey must be 48 or 96 bytes, got {n}")),
        };
        let pk = G1Affine::from_compressed(&pk_bytes)
            .into_option()
            .ok_or_else(|| "aggregate pubkey is not a valid compressed G1 point".to_string())?;
        if !bool::from(pk.is_torsion_free()) || bool::from(pk.is_identity()) {
            return Err(
                "aggregate pubkey is identity or outside the prime-order subgroup".to_string(),
            );
        }

        let sig_bytes: [u8; 96] = signature
            .try_into()
            .map_err(|_| format!("signature must be 96 bytes, got {}", signature.len()))?;
        let sig = G2Affine::from_compressed(&sig_bytes)
            .into_option()
            .ok_or_else(|| "signature is not a valid compressed G2 point".to_string())?;
        if !bool::from(sig.is_torsion_free()) || bool::from(sig.is_identity()) {
            return Err("signature is identity or outside the prime-order subgroup".to_string());
        }

        let h_msg = crate::chain::finality::hash_to_g2(signing_root);
        let g1_gen_neg = -G1Affine::generator();
        let pairing =
            bls12_381::multi_miller_loop(&[(&pk, &h_msg.into()), (&g1_gen_neg, &sig.into())])
                .final_exponentiation();
        if pairing != bls12_381::Gt::identity() {
            return Err("aggregate signature does not verify over the signing root".to_string());
        }
        Ok(())
    }

    fn sync_committee_closed(&self) -> bool {
        false
    }
}

/// The adapter families this binary can construct.
///
/// Data, so it can be
/// persisted with the registration and reconstructed on restart: a domain
/// whose adapter cannot be rebuilt from its stored spec is a domain the node
/// silently stops serving, and that must be a loud error instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterSpec {
    /// Ethereum sync-committee finality, bound to one network and one PINNED
    /// sync committee. The BLS verifier is installed by
    /// the node at construction; the spec carries only the data. A spec
    /// without a committee is the closed admission state (decision C,
    /// interim): `register_domain` refuses it.
    EthereumSync {
        network: String,
        #[serde(default)]
        committee: Option<crate::cross_domain::external::ethereum::PinnedCommittee>,
    },
    /// `BudZKVM` validity proofs for one network, pinned to one program and
    /// one chain. A spec without the pins is
    /// the closed admission state: `register_domain` refuses it.
    ZkVm {
        network: String,
        #[serde(default)]
        program_hash: Option<[u8; 32]>,
        #[serde(default)]
        chain_id: Option<u64>,
    },
    /// Bitcoin SPV header-chain finality for one network, pinned to one
    /// trusted checkpoint. APPENDED LAST: this enum is persisted in consensus
    /// state through bincode, so inserting a variant in the middle would
    /// reinterpret every stored registration (STRX-194-01). A spec without
    /// an anchor is the closed admission state: `register_domain` refuses it.
    BitcoinSpv {
        network: String,
        #[serde(default)]
        anchor: Option<PinnedBitcoinAnchor>,
    },
    /// Tendermint/CometBFT commit finality for one network, pinned to one chain
    /// id. APPENDED LAST, for the same bincode reason as `BitcoinSpv`: this
    /// enum is persisted in consensus state, so inserting a variant in the
    /// middle would reinterpret every stored registration. A spec with an
    /// empty chain id is the closed admission state: `register_domain`
    /// refuses it, because a commit's chain id is part of every sign byte and
    /// an unpinned adapter would verify any chain's commit.
    TendermintCommit {
        network: String,
        chain_id: String,
        /// Canonical [`crate::cross_domain::external::tendermint::validator_set_commitment`]
        /// pinned by governance for `network`. `None` is the closed admission state.
        #[serde(default)]
        validator_set_hash: Option<[u8; 32]>,
    },
    /// Modular 2D Data-Availability Sampling (`DAS`) + Namespace Merkle Tree
    /// (`NMT`) light-client finality bound to a governance-pinned namespace
    /// and slashable attestation committee. APPENDED LAST (tag `4`).
    DataAvailability {
        network: String,
        #[serde(default)]
        committee: Option<crate::cross_domain::external::da_sampling::PinnedDaCommittee>,
    },
    /// Linear chained BFT (`HotStuff` 3-chain QC rule) finality bound to a
    /// governance-pinned epoch validator set. APPENDED LAST (tag `5`).
    HotStuffQc {
        network: String,
        #[serde(default)]
        committee: Option<crate::cross_domain::external::hotstuff::PinnedHotStuffCommittee>,
    },
    /// Stake-weighted round-DAG BFT (`Bullshark` anchor + wave-commit quorum)
    /// finality bound to a governance-pinned epoch committee. APPENDED LAST (tag `6`).
    DagCertificate {
        network: String,
        #[serde(default)]
        committee: Option<crate::cross_domain::external::dag_bft::PinnedDagCommittee>,
    },
    /// Dual-quorum `Casper-FFG` two-epoch checkpoint finality bound to a
    /// governance-pinned epoch validator set. APPENDED LAST (tag `7`).
    CasperFfg {
        network: String,
        #[serde(default)]
        committee: Option<crate::cross_domain::external::casper_ffg::PinnedFfgCommittee>,
    },
    /// Uncertified three-round `Mysticeti` `DAG-BFT` direct-commit finality bound
    /// to a governance-pinned epoch committee. APPENDED LAST (tag `8`).
    MysticetiDag {
        network: String,
        #[serde(default)]
        committee: Option<crate::cross_domain::external::mysticeti_dag::PinnedMysticetiCommittee>,
    },
    /// `BitVM2` / `DisproveScript` optimistic-ZK `PoW` covenant finality bound to
    /// a governance-pinned `PoW` checkpoint, guest program, and operator key.
    /// APPENDED LAST (tag `9`).
    BitVmCovenant {
        network: String,
        #[serde(default)]
        anchor: Option<crate::cross_domain::external::bitvm_covenant::PinnedBitVmAnchor>,
    },
    /// `Solana Tower-BFT` epoch-slot finality bound to a governance-pinned
    /// epoch (`encode_adapter_spec` tag `10`).
    SolanaTowerBft {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::solana_tower_bft::PinnedSolEpoch>,
    },
    /// `Proof-of-Space+VDF` plot-chain finality bound to a governance-pinned
    /// anchor (`encode_adapter_spec` tag `11`).
    PoSpaceVdf {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::pospace_vdf::PinnedPoSpaceAnchor>,
    },
    /// `Aptos Jolteon/Dumbo-NG` epoch-BFT finality bound to a governance-pinned
    /// epoch state (`encode_adapter_spec` tag `12`).
    AptosJolteonBft {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::aptos_jolteon_bft::PinnedJolteonEpochState>,
    },
    /// `Near Doomslug` epoch block-producer finality bound to a
    /// governance-pinned epoch (`encode_adapter_spec` tag `13`).
    NearDoomslugBft {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::near_doomslug::PinnedNearEpoch>,
    },
    /// Chain-Key NI-DKG subnet root finality bound to a governance-pinned
    /// chain-key root (`encode_adapter_spec` tag `14`).
    ChainKeyNiDkg {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::chain_key_ni_dkg::PinnedChainKeyRoot>,
    },
    /// Babylon / BTC-restaking EOTS finality bound to one network and one
    /// governance-pinned epoch-key table plus Bitcoin weak-subjectivity
    /// anchor (`encode_adapter_spec` tag `15`). A spec without a pin is the
    /// closed admission state: `register_domain` refuses it.
    BabylonEots {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::babylon_eots::PinnedBabylonEots>,
    },
    /// Sublinear `NIPoPoW` superblock finality (Kiayias-Miller-Zindros,
    /// EUROCRYPT 2020) for a `PoW` chain, bound to a governance-pinned genesis
    /// and KMZ `(m, k)` parameters (`encode_adapter_spec` tag `16`).
    ///
    /// Why this family and not a linear SPV one: the promise a `PoW` chain
    /// makes is work, and `NIPoPoW` verifies genesis-to-tip work in
    /// `O(m log|C| + k)` headers under pure SHA-256 - the one primitive here
    /// Shor's algorithm does not touch. A spec without a genesis anchor is the
    /// closed admission state: `register_domain` refuses it, because a
    /// superblock proof says nothing about *which* chain it is a proof of
    /// until a genesis is pinned.
    NipopowSuperblock {
        network: String,
        #[serde(default)]
        genesis: Option<crate::cross_domain::external::nipopow::PinnedNipopowGenesis>,
    },
    /// PHANTOM-GHOSTDAG `k`-cluster blockDAG `PoW` finality (Kaspa family,
    /// `encode_adapter_spec` tag `17`).
    ///
    /// A blockDAG is where sublinear `PoW` stops being enough on its own: a
    /// `NIPoPoW` superchain is a proof about one chain, and the ledger here is
    /// a DAG whose finality is a blue-score depth over a `k`-cluster coloring.
    /// So this family is anchored by a pruning-point checkpoint carrying the
    /// anchor's `blue_score` and `blue_work`, and the pin also fixes `k`, the
    /// parent bound, the merge-depth bound and the required blue depth. A spec
    /// without that anchor is the closed admission state: `register_domain`
    /// refuses it, because a DAG certificate says nothing about which DAG it
    /// belongs to until a checkpoint is pinned.
    Ghostdag {
        network: String,
        #[serde(default)]
        anchor: Option<crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor>,
    },
    /// Leaderless asynchronous AC S BFT finality (`HoneyBadgerBFT`,
    /// `encode_adapter_spec` tag `18`).
    ///
    /// This is the first family here whose finality is *protocol* finality
    /// under an honest majority rather than a work bound: an epoch's
    /// asynchronous common subset is decided by an `N - f` disabled signature profile quorum, so
    /// the pin that matters is the committee (genesis, epoch, validator keys)
    /// and not a difficulty. A spec without that committee is the closed
    /// admission state: a certificate signed by keys nobody pinned certifies
    /// nothing.
    HoneyBadgerBft {
        network: String,
        #[serde(default)]
        committee:
            Option<crate::cross_domain::external::honeybadger_bft::PinnedHoneyBadgerCommittee>,
    },
    /// Heterogeneous multi-prover (STARK + PQ leg) fault-proof finality bound
    /// to a governance-pinned config (`encode_adapter_spec` tag `19`).
    HeterogeneousMultiProver {
        network: String,
        #[serde(default)]
        pinned: Option<
            crate::cross_domain::external::heterogeneous_multiprover::PinnedMultiProverConfig,
        >,
    },
    /// `Stark validity rollup` state-transition finality bound to a
    /// governance-pinned program and trusted batch (`encode_adapter_spec` tag `20`).
    StarkValidityRollup {
        network: String,
        #[serde(default)]
        pinned:
            Option<crate::cross_domain::external::stark_validity_rollup::PinnedStarkRollupConfig>,
    },
    /// Merged-mining `AuxPoW` with a proof-of-participation signer set, bound
    /// to a governance-pinned parent anchor (`encode_adapter_spec` tag `21`).
    AuxPowPop {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::auxpow_pop::PinnedAuxPowAnchor>,
    },
    /// Based preconfirmation with `FOCIL` inclusion lists, bound to a pinned
    /// L1 proposer committee (`encode_adapter_spec` tag `22`).
    BasedPreconf {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::based_preconf::PinnedBasedPreconfCommittee>,
    },
    /// Mina-style succinct recursive finality, bound to a pinned genesis and
    /// step program (`encode_adapter_spec` tag `23`).
    MinaSuccinctRecursive {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::mina_recursive::PinnedSuccinctGenesis>,
    },
    /// Cardano Ouroboros Praos with Mithril stake certificates, bound to a
    /// pinned per-epoch stake table (`encode_adapter_spec` tag `24`).
    OuroborosMithril {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::ouroboros_mithril::PinnedPraosEpochs>,
    },
    /// Restaking AVS with EOTS attribution, bound to a pinned operator and
    /// quorum set (`encode_adapter_spec` tag `25`).
    RestakingAvs {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::restaking_avs::PinnedRestakingAvsSet>,
    },
    /// Simplex two-round BFT finality, bound to a pinned epoch committee
    /// (`encode_adapter_spec` tag `26`).
    SimplexBft {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::simplex_bft::PinnedSimplexCommittee>,
    },
    /// Stellar federated Byzantine agreement (SCP), bound to a pinned quorum
    /// tier (`encode_adapter_spec` tag `27`).
    StellarScp {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::stellar_fba::PinnedScpTier>,
    },
    /// TON masterchain Catchain BFT finality, bound to a pinned key-block
    /// validator set (`encode_adapter_spec` tag `28`).
    TonCatchainBft {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::ton_catchain::PinnedTonMasterchainAnchor>,
    },
    /// Polkadot / Substrate GRANDPA prefix finality, bound to a pinned
    /// weighted authority set (`encode_adapter_spec` tag `29`).
    PolkadotGrandpa {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet>,
    },
    /// Avalanche `Snowman` finality read through Warp messages, bound to a
    /// pinned P-Chain subnet validator table (`encode_adapter_spec` tag `30`).
    AvalancheWarp {
        network: String,
        #[serde(default)]
        pinned: Option<crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet>,
    },
}

impl AdapterSpec {
    /// The governance pin this spec needs when its family carries its trust
    /// anchor inline: `None` for every other family and for an inline family
    /// without its anchor (refused closed on its own).
    ///
    /// The digest covers the family byte and the whole spec encoding, so any
    /// change to the anchor, the network or the family is a different pin.
    #[must_use]
    fn inline_spec_pin(&self) -> Option<Result<PinnedInlineSpec, String>> {
        if !matches!(
            self,
            Self::SolanaTowerBft {
                pinned: Some(_),
                ..
            } | Self::PoSpaceVdf {
                pinned: Some(_),
                ..
            } | Self::AptosJolteonBft {
                pinned: Some(_),
                ..
            } | Self::NearDoomslugBft {
                pinned: Some(_),
                ..
            } | Self::ChainKeyNiDkg {
                pinned: Some(_),
                ..
            } | Self::HeterogeneousMultiProver {
                pinned: Some(_),
                ..
            } | Self::StarkValidityRollup {
                pinned: Some(_),
                ..
            } | Self::AuxPowPop {
                pinned: Some(_),
                ..
            } | Self::BasedPreconf {
                pinned: Some(_),
                ..
            } | Self::MinaSuccinctRecursive {
                pinned: Some(_),
                ..
            } | Self::RestakingAvs {
                pinned: Some(_),
                ..
            } | Self::SimplexBft {
                pinned: Some(_),
                ..
            } | Self::StellarScp {
                pinned: Some(_),
                ..
            } | Self::TonCatchainBft {
                pinned: Some(_),
                ..
            }
        ) {
            return None;
        }
        let family = self.verifier_family() as u8;
        Some(
            bincode::serialize(self)
                .map_err(|e| e.to_string())
                .map(|bytes| PinnedInlineSpec {
                    family,
                    spec_digest: crate::core::hash::hash_fields_bytes(&[
                        b"BDLM_INLINE_SPEC_PIN_V1",
                        &[family],
                        &bytes,
                    ]),
                }),
        )
    }

    /// The anchors governance has to pin for this spec's network before the
    /// domain can register, one `PinExternalAnchor` decision each. The spec
    /// repeats its anchor and the registration compares the two, so the
    /// decision can be written from the spec alone.
    ///
    /// Empty for `BudZKVM` proofs: the program hash in the spec is the anchor,
    /// and it stands for itself. A Cardano spec names one per epoch.
    ///
    /// Public: exposed for the client that drafts the decision.
    ///
    /// # Errors
    ///
    /// A spec without its anchor, or one that cannot be encoded.
    pub fn governance_anchors(&self) -> Result<Vec<PinnedExternalAnchor>, String> {
        use PinnedExternalAnchor as Anchor;
        if let Some(pin) = self.inline_spec_pin() {
            return pin.map(|pin| vec![Anchor::InlineSpec(pin)]);
        }
        let one = match self {
            Self::ZkVm { .. } => return Ok(Vec::new()),
            Self::OuroborosMithril { pinned, .. } => {
                return pinned
                    .as_ref()
                    .map(|pin| {
                        pin.epochs
                            .iter()
                            .cloned()
                            .map(Anchor::OuroborosEpoch)
                            .collect()
                    })
                    .ok_or_else(|| "the spec carries no anchor".into())
            }
            Self::TendermintCommit {
                chain_id,
                validator_set_hash,
                ..
            } => validator_set_hash.map(|validator_set_hash| {
                Anchor::Tendermint(
                    crate::cross_domain::external::tendermint::PinnedTendermintAnchor {
                        chain_id: chain_id.clone(),
                        validator_set_hash,
                    },
                )
            }),
            Self::EthereumSync { committee, .. } => committee.clone().map(Anchor::Ethereum),
            Self::BitcoinSpv { anchor, .. } => anchor.clone().map(Anchor::Bitcoin),
            Self::DataAvailability { committee, .. } => committee.clone().map(Anchor::Da),
            Self::HotStuffQc { committee, .. } => committee.clone().map(Anchor::HotStuff),
            Self::DagCertificate { committee, .. } => committee.clone().map(Anchor::Dag),
            Self::CasperFfg { committee, .. } => committee.clone().map(Anchor::CasperFfg),
            Self::MysticetiDag { committee, .. } => committee.clone().map(Anchor::Mysticeti),
            Self::BitVmCovenant { anchor, .. } => anchor.clone().map(Anchor::BitVm),
            Self::BabylonEots { pinned, .. } => pinned.clone().map(Anchor::BabylonEots),
            Self::NipopowSuperblock { genesis, .. } => genesis.clone().map(Anchor::Nipopow),
            Self::Ghostdag { anchor, .. } => anchor.clone().map(Anchor::Ghostdag),
            Self::HoneyBadgerBft { committee, .. } => committee.clone().map(Anchor::HoneyBadger),
            Self::PolkadotGrandpa { pinned, .. } => pinned.clone().map(Anchor::Grandpa),
            Self::AvalancheWarp { pinned, .. } => pinned.clone().map(Anchor::AvalancheSubnet),
            // The inline families were answered above when they carry their
            // anchor.
            Self::SolanaTowerBft { .. }
            | Self::PoSpaceVdf { .. }
            | Self::AptosJolteonBft { .. }
            | Self::NearDoomslugBft { .. }
            | Self::ChainKeyNiDkg { .. }
            | Self::HeterogeneousMultiProver { .. }
            | Self::StarkValidityRollup { .. }
            | Self::AuxPowPop { .. }
            | Self::BasedPreconf { .. }
            | Self::MinaSuccinctRecursive { .. }
            | Self::RestakingAvs { .. }
            | Self::SimplexBft { .. }
            | Self::StellarScp { .. }
            | Self::TonCatchainBft { .. } => None,
        };
        one.map(|anchor| vec![anchor])
            .ok_or_else(|| "the spec carries no anchor".into())
    }

    /// Whether `family` (an `ExternalVerifierFamily` byte) is one whose trust
    /// anchor travels inline in its spec.
    #[must_use]
    fn is_inline_pinned_family(family: u8) -> bool {
        use crate::domain::finality_proof_model::ExternalVerifierFamily as Family;
        [
            Family::SolanaTowerBft,
            Family::PoSpaceVdf,
            Family::AptosJolteonBft,
            Family::NearDoomslugBft,
            Family::ChainKeyNiDkg,
            Family::HeterogeneousMultiProver,
            Family::StarkValidityRollup,
            Family::AuxPowPop,
            Family::BasedPreconf,
            Family::MinaSuccinctRecursive,
            Family::RestakingAvs,
            Family::SimplexBft,
            Family::StellarScp,
            Family::TonCatchainBft,
        ]
        .iter()
        .any(|f| *f as u8 == family)
    }

    /// The built-in verifier family this spec is registered as.
    ///
    /// The spec variant is the registration decision; the descriptor a built
    /// adapter advertises is adapter-supplied and may drift. Admission holds
    /// the descriptor to this family (see [`Self::check_family_binding`]), so
    /// the finality policy never prices a family other than the one that was
    /// registered.
    #[must_use]
    const fn verifier_family(&self) -> crate::domain::finality_proof_model::ExternalVerifierFamily {
        use crate::domain::finality_proof_model::ExternalVerifierFamily as Family;
        match self {
            Self::EthereumSync { .. } => Family::EthereumGasperSync,
            Self::ZkVm { .. } => Family::BudZkVmExecution,
            Self::BitcoinSpv { .. } => Family::BitcoinNakamotoPow,
            Self::TendermintCommit { .. } => Family::TendermintBft,
            Self::DataAvailability { .. } => Family::CelestiaDas,
            Self::HotStuffQc { .. } => Family::HotStuffChainedBft,
            Self::DagCertificate { .. } => Family::BullsharkDagBft,
            Self::CasperFfg { .. } => Family::CasperFfg,
            Self::MysticetiDag { .. } => Family::MysticetiDag,
            Self::BitVmCovenant { .. } => Family::BitVmCovenant,
            Self::SolanaTowerBft { .. } => Family::SolanaTowerBft,
            Self::PoSpaceVdf { .. } => Family::PoSpaceVdf,
            Self::AptosJolteonBft { .. } => Family::AptosJolteonBft,
            Self::NearDoomslugBft { .. } => Family::NearDoomslugBft,
            Self::ChainKeyNiDkg { .. } => Family::ChainKeyNiDkg,
            Self::BabylonEots { .. } => Family::BabylonEots,
            Self::NipopowSuperblock { .. } => Family::NipopowSuperblock,
            Self::Ghostdag { .. } => Family::GhostdagPow,
            Self::HoneyBadgerBft { .. } => Family::HoneyBadgerBft,
            Self::HeterogeneousMultiProver { .. } => Family::HeterogeneousMultiProver,
            Self::StarkValidityRollup { .. } => Family::StarkValidityRollup,
            Self::AuxPowPop { .. } => Family::AuxPowPop,
            Self::BasedPreconf { .. } => Family::BasedPreconf,
            Self::MinaSuccinctRecursive { .. } => Family::MinaSuccinctRecursive,
            Self::OuroborosMithril { .. } => Family::OuroborosMithril,
            Self::RestakingAvs { .. } => Family::RestakingAvs,
            Self::SimplexBft { .. } => Family::SimplexBft,
            Self::StellarScp { .. } => Family::StellarScp,
            Self::TonCatchainBft { .. } => Family::TonCatchainBft,
            Self::PolkadotGrandpa { .. } => Family::PolkadotGrandpa,
            Self::AvalancheWarp { .. } => Family::AvalancheWarp,
        }
    }

    /// Refuses a descriptor whose `consensus_kind` is not the canonical kind
    /// of the family this spec is registered as.
    ///
    /// # Errors
    ///
    /// [`IntakeError::FamilyBindingMismatch`] naming both kinds.
    fn check_family_binding(&self, descriptor: &AdapterDescriptor) -> Result<(), IntakeError> {
        let expected = self.verifier_family().consensus_kind();
        if descriptor.consensus_kind == expected {
            Ok(())
        } else {
            Err(IntakeError::FamilyBindingMismatch {
                expected: expected.to_string(),
                found: descriptor.consensus_kind.clone(),
            })
        }
    }

    /// The network this spec serves. Every variant carries one; the accessor
    /// exists so the intake can index registrations without matching.
    #[must_use]
    pub fn network(&self) -> &str {
        match self {
            Self::EthereumSync { network, .. }
            | Self::ZkVm { network, .. }
            | Self::BitcoinSpv { network, .. }
            | Self::TendermintCommit { network, .. }
            | Self::DataAvailability { network, .. }
            | Self::HotStuffQc { network, .. }
            | Self::DagCertificate { network, .. }
            | Self::CasperFfg { network, .. }
            | Self::MysticetiDag { network, .. }
            | Self::BitVmCovenant { network, .. }
            | Self::BabylonEots { network, .. }
            | Self::NipopowSuperblock { network, .. }
            | Self::Ghostdag { network, .. }
            | Self::HoneyBadgerBft { network, .. }
            | Self::SolanaTowerBft { network, .. }
            | Self::PoSpaceVdf { network, .. }
            | Self::AptosJolteonBft { network, .. }
            | Self::NearDoomslugBft { network, .. }
            | Self::ChainKeyNiDkg { network, .. }
            | Self::HeterogeneousMultiProver { network, .. }
            | Self::StarkValidityRollup { network, .. }
            | Self::AuxPowPop { network, .. }
            | Self::BasedPreconf { network, .. }
            | Self::MinaSuccinctRecursive { network, .. }
            | Self::OuroborosMithril { network, .. }
            | Self::RestakingAvs { network, .. }
            | Self::SimplexBft { network, .. }
            | Self::StellarScp { network, .. }
            | Self::TonCatchainBft { network, .. }
            | Self::PolkadotGrandpa { network, .. }
            | Self::AvalancheWarp { network, .. } => network,
        }
    }

    /// The canonical hard-fork activation heights this spec's network pins.
    ///
    /// A public Ethereum network forks at fixed epochs, so its Deneb
    /// (evidence versions 2 and 4) and Electra (version 3) slots are part of
    /// the adapter definition, not of anyone's say-so. A fork schedule may not
    /// move a pinned version earlier than its slot, and a live-bonded prover
    /// may queue the canonical transition when the registrant does not. Every
    /// other network pins nothing.
    #[must_use]
    fn pinned_fork_schedule(&self) -> Vec<PinnedForkRule> {
        const SLOTS_PER_EPOCH: u64 = 32;
        let (deneb_epoch, electra_epoch) = match self {
            Self::EthereumSync { network, .. } => match network.as_str() {
                "mainnet" => (269_568, 364_032),
                "sepolia" => (132_608, 222_464),
                "holesky" => (29_696, 115_968),
                _ => return Vec::new(),
            },
            _ => return Vec::new(),
        };
        let rule = |evidence_version, epoch: u64| PinnedForkRule {
            evidence_version,
            activation_height: epoch * SLOTS_PER_EPOCH,
        };
        vec![
            rule(2, deneb_epoch),
            rule(3, electra_epoch),
            rule(4, deneb_epoch),
        ]
    }

    /// The pinned activation height of `evidence_version`, if this spec's
    /// network pins one.
    #[must_use]
    pub fn pinned_fork_height(&self, evidence_version: u32) -> Option<u64> {
        self.pinned_fork_schedule()
            .into_iter()
            .find(|rule| rule.evidence_version == evidence_version)
            .map(|rule| rule.activation_height)
    }

    /// Builds the live adapter. `bls` is the node's pairing implementation,
    /// injected so this module can be tested without curve arithmetic and so
    /// the spec stays serializable. `golden` is attached when the caller is
    /// about to run admission - `admit` refuses an adapter without a golden
    /// sample, by design - and omitted on the plain verification path, where
    /// a golden sample would be dead weight.
    #[must_use]
    pub fn build(
        &self,
        bls: Option<Box<dyn BlsVerifier>>,
        golden: Option<RawConsensusEvidence>,
    ) -> Box<dyn ExternalFinalityAdapter> {
        use crate::cross_domain::external::{
            babylon_eots::BabylonEotsAdapter, bitvm_covenant::BitVmCovenantAdapter,
            casper_ffg::CasperFfgAdapter, da_sampling::DataAvailabilityAdapter,
            dag_bft::BullsharkDagAdapter, hotstuff::HotStuffThreeChainAdapter,
            mysticeti_dag::MysticetiDagAdapter,
        };
        match self {
            Self::EthereumSync { network, committee } => box_with_golden(
                || EthereumSyncAdapter::new(network, committee.clone(), bls),
                golden,
                EthereumSyncAdapter::with_golden,
            ),
            Self::ZkVm {
                network,
                program_hash,
                chain_id,
            } => box_with_golden(
                || ZkVmFinalityAdapter::new(network, *program_hash, *chain_id),
                golden,
                ZkVmFinalityAdapter::with_golden,
            ),
            Self::BitcoinSpv { network, anchor } => box_with_golden(
                || BitcoinSpvAdapter::new(network, anchor.clone()),
                golden,
                BitcoinSpvAdapter::with_golden,
            ),
            Self::TendermintCommit {
                network,
                chain_id,
                validator_set_hash,
            } => box_with_golden(
                || TendermintFinalityAdapter::new_pinned(network, chain_id, *validator_set_hash),
                golden,
                TendermintFinalityAdapter::with_golden,
            ),
            Self::DataAvailability { network, committee } => box_with_golden(
                || DataAvailabilityAdapter::new(network, committee.clone()),
                golden,
                DataAvailabilityAdapter::with_golden,
            ),
            Self::HotStuffQc { network, committee } => box_with_golden(
                || HotStuffThreeChainAdapter::new(network, committee.clone()),
                golden,
                HotStuffThreeChainAdapter::with_golden,
            ),
            Self::DagCertificate { network, committee } => box_with_golden(
                || BullsharkDagAdapter::new(network, committee.clone()),
                golden,
                BullsharkDagAdapter::with_golden,
            ),
            Self::CasperFfg { network, committee } => box_with_golden(
                || CasperFfgAdapter::new_optional(network, committee.clone()),
                golden,
                CasperFfgAdapter::with_golden,
            ),
            Self::MysticetiDag { network, committee } => box_with_golden(
                || MysticetiDagAdapter::new(network, committee.clone()),
                golden,
                MysticetiDagAdapter::with_golden,
            ),
            Self::BitVmCovenant { network, anchor } => box_with_golden(
                || BitVmCovenantAdapter::new(network, anchor.clone()),
                golden,
                BitVmCovenantAdapter::with_golden,
            ),
            Self::BabylonEots { network, pinned } => box_with_golden(
                || match pinned {
                    Some(pinned) => pinned.build_adapter(network),
                    // `None` is the closed admission state: `register_domain`
                    // refuses it before this is ever built, and a spec that
                    // somehow reaches here verifies nothing (chain id 0, no
                    // keys, no anchor).
                    None => BabylonEotsAdapter::new(network, 0),
                },
                golden,
                BabylonEotsAdapter::with_golden,
            ),
            Self::NipopowSuperblock { network, genesis } => box_with_golden(
                || {
                    crate::cross_domain::external::nipopow::NipopowAdapter::new(
                        network,
                        genesis.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::nipopow::NipopowAdapter::with_golden,
            ),
            Self::Ghostdag { network, anchor } => box_with_golden(
                || {
                    crate::cross_domain::external::ghostdag::GhostdagPowAdapter::new(
                        network,
                        anchor.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::ghostdag::GhostdagPowAdapter::with_golden,
            ),
            Self::HoneyBadgerBft { network, committee } => box_with_golden(
                || {
                    crate::cross_domain::external::honeybadger_bft::HoneyBadgerBftAdapter::new(
                        network,
                        committee.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::honeybadger_bft::HoneyBadgerBftAdapter::with_golden,
            ),
            Self::SolanaTowerBft { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::solana_tower_bft::SolanaTowerBftAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::solana_tower_bft::SolanaTowerBftAdapter::with_golden,
            ),
            Self::PoSpaceVdf { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::pospace_vdf::PoSpaceVdfAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::pospace_vdf::PoSpaceVdfAdapter::with_golden,
            ),
            Self::AptosJolteonBft { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::aptos_jolteon_bft::AptosJolteonAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::aptos_jolteon_bft::AptosJolteonAdapter::with_golden,
            ),
            Self::NearDoomslugBft { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::near_doomslug::NearDoomslugAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::near_doomslug::NearDoomslugAdapter::with_golden,
            ),
            Self::ChainKeyNiDkg { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::chain_key_ni_dkg::ChainKeyNiDkgAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::chain_key_ni_dkg::ChainKeyNiDkgAdapter::with_golden,
            ),
            Self::HeterogeneousMultiProver { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::heterogeneous_multiprover::HeterogeneousMultiProverAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::heterogeneous_multiprover::HeterogeneousMultiProverAdapter::with_golden,
            ),
            Self::StarkValidityRollup { network, pinned } => box_with_golden(
                || {
                    crate::cross_domain::external::stark_validity_rollup::StarkValidityRollupAdapter::new(
                        network,
                        pinned.clone(),
                    )
                },
                golden,
                crate::cross_domain::external::stark_validity_rollup::StarkValidityRollupAdapter::with_golden,
            ),
            Self::AuxPowPop { network, pinned } => box_with_golden(
                || crate::cross_domain::external::auxpow_pop::AuxPowPopAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::auxpow_pop::AuxPowPopAdapter::with_golden,
            ),
            Self::BasedPreconf { network, pinned } => box_with_golden(
                || crate::cross_domain::external::based_preconf::BasedPreconfAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::based_preconf::BasedPreconfAdapter::with_golden,
            ),
            Self::MinaSuccinctRecursive { network, pinned } => box_with_golden(
                || crate::cross_domain::external::mina_recursive::SuccinctRecursiveAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::mina_recursive::SuccinctRecursiveAdapter::with_golden,
            ),
            Self::OuroborosMithril { network, pinned } => box_with_golden(
                || {
                    // `None` is the closed admission state: `register_domain`
                    // refuses it, and an adapter built from it holds no epoch
                    // stake, so it certifies nothing.
                    pinned.as_ref().map_or_else(
                        || {
                            crate::cross_domain::external::ouroboros_mithril::OuroborosMithrilAdapter::new(
                                network, 0,
                            )
                        },
                        |pin| pin.build_adapter(network),
                    )
                },
                golden,
                crate::cross_domain::external::ouroboros_mithril::OuroborosMithrilAdapter::with_golden,
            ),
            Self::RestakingAvs { network, pinned } => box_with_golden(
                || crate::cross_domain::external::restaking_avs::RestakingAvsAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::restaking_avs::RestakingAvsAdapter::with_golden,
            ),
            Self::SimplexBft { network, pinned } => box_with_golden(
                || crate::cross_domain::external::simplex_bft::SimplexBftAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::simplex_bft::SimplexBftAdapter::with_golden,
            ),
            Self::StellarScp { network, pinned } => box_with_golden(
                || crate::cross_domain::external::stellar_fba::StellarScpAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::stellar_fba::StellarScpAdapter::with_golden,
            ),
            Self::TonCatchainBft { network, pinned } => box_with_golden(
                || crate::cross_domain::external::ton_catchain::TonCatchainAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::ton_catchain::TonCatchainAdapter::with_golden,
            ),
            Self::PolkadotGrandpa { network, pinned } => box_with_golden(
                || crate::cross_domain::external::polkadot_grandpa::PolkadotGrandpaAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::polkadot_grandpa::PolkadotGrandpaAdapter::with_golden,
            ),
            Self::AvalancheWarp { network, pinned } => box_with_golden(
                || crate::cross_domain::external::avalanche_warp::AvalancheWarpAdapter::new(network, pinned.clone()),
                golden,
                crate::cross_domain::external::avalanche_warp::AvalancheWarpAdapter::with_golden,
            ),
        }
    }
}

/// The admission test a registration runs, for an adapter author to run
/// before bonding anything: the spec is built exactly as
/// [`IntakeState::register_domain`] builds it, with the node's pairing check
/// where the family needs one, and judged by [`admit`].
///
/// Only the adapter's own test runs here. The registration also requires that
/// governance pinned the spec's committee or anchor for its network, and it
/// checks the economics; those are the node's state, not the author's file.
#[must_use]
pub fn admit_spec(
    spec: &AdapterSpec,
    golden: RawConsensusEvidence,
    policy: &VerificationPolicy,
) -> crate::cross_domain::external::AdmissionReport {
    admit(spec.build(author_bls(spec), Some(golden)).as_ref(), policy)
}

/// Why `golden` does not verify under `spec`, in the adapter's words; none
/// when it does. [`admit_spec`] counts, this says what to mend.
#[must_use]
pub fn golden_refusal(
    spec: &AdapterSpec,
    golden: &RawConsensusEvidence,
    policy: &VerificationPolicy,
) -> Option<String> {
    let adapter = spec.build(author_bls(spec), None);
    adapter.verify(golden, policy).err().map(|e| e.to_string())
}

fn author_bls(spec: &AdapterSpec) -> Option<Box<dyn BlsVerifier>> {
    if matches!(spec, AdapterSpec::EthereumSync { .. }) {
        Some(Box::new(PairingBls))
    } else {
        None
    }
}

/// The refusal of a self-test that did not pass, with the reason the golden
/// sample was refused for.
fn admission_refused(
    adapter: &dyn ExternalFinalityAdapter,
    golden: &RawConsensusEvidence,
    policy: &VerificationPolicy,
    report: &AdmissionReport,
) -> IntakeError {
    IntakeError::AdmissionRefused {
        golden_refusal: adapter.verify(golden, policy).err().map(|e| e.to_string()),
        passed: report.passed(),
        total: report.total(),
        failing: report.failing_probe_names(),
    }
}

fn box_with_golden<A: ExternalFinalityAdapter + 'static>(
    make: impl FnOnce() -> A,
    golden: Option<RawConsensusEvidence>,
    attach: impl FnOnce(A, RawConsensusEvidence) -> A,
) -> Box<dyn ExternalFinalityAdapter> {
    let adapter = make();
    Box::new(match golden {
        Some(sample) => attach(adapter, sample),
        None => adapter,
    })
}

/// Everything one registration carries, as one value.
///
/// A struct rather than
/// seven positional parameters, at the intake and across the actor channel
/// alike: positional registration data is how a bond and a ceiling get
/// swapped silently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationRequest {
    pub spec: AdapterSpec,
    pub policy: VerificationPolicy,
    pub economics: DomainEconomics,
    pub versions: VersionPolicy,
    pub bond_atoms: u128,
    pub poster: Address,
    /// The known-good evidence sample admission verifies against. Required:
    /// `admit` refuses an adapter with no golden sample, so asking for it at
    /// the boundary keeps the refusal early and legible.
    pub golden: RawConsensusEvidence,
}

/// One registered intake entry: the spec to rebuild the adapter, and the
/// policy evidence is verified under.
///
/// The policy is stored, not re-derived,
/// because "which policy was this attestation accepted under" is a question
/// an auditor asks about the past, and the past must not change when the
/// default does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeEntry {
    pub spec: AdapterSpec,
    pub policy: VerificationPolicy,
    /// The admission report the domain was registered under, kept whole so
    /// the probe names and outcomes stay readable after registration.
    pub admission: AdmissionReport,
    /// The golden sample admission verified. Stored because readmission and
    /// probe replay both need it later, and "later" must not depend on the
    /// original registrar still being around to resupply it.
    pub golden: RawConsensusEvidence,
    /// The account that posted the registration bond. It alone may change
    /// this registration's own rules (version forks, the quorum policy,
    /// readmission after a fault): those are decisions about the bond it
    /// posted, not about the network, so no other key holds them.
    #[serde(default)]
    pub registrant: Address,
}

/// The consensus-resident intake state: the framework registry plus the
/// entries needed to rebuild each adapter. This is the struct `Blockchain`
/// holds and the storage layer persists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeState {
    pub registry: ExternalDomainRegistry,
    #[serde(with = "crate::core::map_keys")]
    pub entries: std::collections::BTreeMap<DomainKey, IntakeEntry>,
    /// Multi-prover quorum rounds for vote-based domains. Serialized with
    /// the rest of the intake, so round progress is inside `state_digest`
    /// and two nodes cannot disagree about a round without disagreeing
    /// about the digest.
    ///
    /// `serde(default)` does NOT keep old serialized
    /// states readable here. Storage is bincode, which is not
    /// self-describing - a state written before this field existed ends
    /// before it, and the decode fails rather than defaulting. The old doc
    /// claimed compatibility that never worked. The honest contract: a
    /// state from before a trailing field was added cannot decode, and the
    /// loader treats that as CRITICAL (refuses to start with a silently
    /// empty intake). A shape change needs a migration, not an attribute.
    #[serde(default)]
    pub quorum: QuorumRounds,
    /// Consensus/governance-pinned Ethereum sync committees keyed by network
    /// name. Permissionless `EthereumSync` registration must match a pinned
    /// committee rather than trusting a registrant-supplied key.
    #[serde(default)]
    pub pinned_ethereum_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::ethereum::PinnedCommittee,
    >,
    /// Governance-pinned Bitcoin SPV checkpoints keyed by external network.
    #[serde(default)]
    pub pinned_bitcoin_anchors: std::collections::BTreeMap<String, PinnedBitcoinAnchor>,
    /// Governance-pinned Tendermint `(chain_id, validator_set_hash)` anchors keyed by network.
    #[serde(default)]
    pub pinned_tendermint_anchors: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::tendermint::PinnedTendermintAnchor,
    >,
    /// Governance-pinned modular DA sampling committees keyed by external network.
    #[serde(default)]
    pub pinned_da_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::da_sampling::PinnedDaCommittee,
    >,
    /// Governance-pinned `HotStuff` 3-chain epoch validator committees keyed by external network.
    #[serde(default)]
    pub pinned_hotstuff_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::hotstuff::PinnedHotStuffCommittee,
    >,
    /// Governance-pinned Bullshark round-DAG BFT committees keyed by external network.
    #[serde(default)]
    pub pinned_dag_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::dag_bft::PinnedDagCommittee,
    >,
    /// Governance-pinned `Casper-FFG` epoch validator committees keyed by external network.
    #[serde(default)]
    pub pinned_casper_ffg_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::casper_ffg::PinnedFfgCommittee,
    >,
    /// Governance-pinned `Mysticeti` uncertified `DAG` committees keyed by external network.
    #[serde(default)]
    pub pinned_mysticeti_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::mysticeti_dag::PinnedMysticetiCommittee,
    >,
    /// Governance-pinned `BitVM2` `PoW` covenant anchors keyed by external network.
    #[serde(default)]
    pub pinned_bitvm_anchors: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::bitvm_covenant::PinnedBitVmAnchor,
    >,
    /// Governance-pinned Babylon EOTS epoch-key tables keyed by external network.
    #[serde(default)]
    pub pinned_babylon_eots_anchors: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::babylon_eots::PinnedBabylonEots,
    >,
    /// Governance-pinned `NIPoPoW` genesis anchors and KMZ `(m, k)` parameters
    /// keyed by external network.
    ///
    /// Inside [`Self::state_digest`] like every other pin map: only a block may
    /// write it. A registrant that could supply its own genesis would be
    /// certifying its own finality.
    #[serde(default)]
    pub pinned_nipopow_genesis: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::nipopow::PinnedNipopowGenesis,
    >,
    /// Governance-pinned `PHANTOM-GHOSTDAG` checkpoint anchors and `k`-cluster
    /// parameters keyed by external network.
    ///
    /// Inside [`Self::state_digest`] like every other pin map: only a block may
    /// write it. A registrant that could choose its own pruning point would be
    /// certifying its own finality.
    #[serde(default)]
    pub pinned_ghostdag_anchors: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor,
    >,
    /// Governance-pinned `HoneyBadgerBFT` epoch committees keyed by external
    /// network.
    ///
    /// Inside [`Self::state_digest`] like every other pin map: only a block may
    /// write it.
    #[serde(default)]
    pub pinned_honeybadger_committees: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::honeybadger_bft::PinnedHoneyBadgerCommittee,
    >,
    /// Deterministic, admin-keyless intake circuit breaker and contradiction
    /// tombstone ledger, folded into [`Self::state_digest`].
    #[serde(default)]
    pub guard: IntakeGuard,
    /// Evidence-format forks waiting out their challenge window before they
    /// change a domain's version policy, folded into [`Self::state_digest`].
    #[serde(default, with = "crate::core::map_keys")]
    pub pending_fork_schedules: std::collections::BTreeMap<DomainKey, PendingForkSchedule>,
    /// Governance-pinned `Ouroboros Praos` epoch stake distributions, keyed by
    /// external network and then by epoch. Registration admits a Cardano spec
    /// only when every epoch it carries equals the one installed here.
    #[serde(default)]
    pub pinned_ouroboros_epochs: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<
            u64,
            crate::cross_domain::external::ouroboros_mithril::EpochStake,
        >,
    >,
    /// Governance-pinned GRANDPA authority sets keyed by external network.
    /// Registration admits a `PolkadotGrandpa` spec only when its inline set
    /// equals the one installed here: a registrant that brought its own
    /// authorities would be certifying its own finality.
    #[serde(default)]
    pub pinned_grandpa_sets: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet,
    >,
    /// Governance-pinned Avalanche P-Chain subnet validator tables keyed by
    /// external network. Registration admits an `AvalancheWarp` spec only
    /// when its inline table equals the one installed here.
    #[serde(default)]
    pub pinned_avalanche_subnets: std::collections::BTreeMap<
        String,
        crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet,
    >,
    /// Rollups settling on a registered Ethereum parent domain, keyed by
    /// [`crate::cross_domain::external::rollup_l1::RollupDomainSpec::domain_key`].
    #[serde(default, with = "crate::core::map_keys")]
    pub rollup_domains: std::collections::BTreeMap<
        DomainKey,
        crate::cross_domain::external::rollup_l1::RollupDomainEntry,
    >,
    /// Governance pins for the inline-anchored families, keyed by external
    /// network. Registration admits such a spec only when its
    /// `AdapterSpec::inline_spec_pin` equals the pin installed here.
    #[serde(default)]
    pub pinned_inline_specs: std::collections::BTreeMap<String, PinnedInlineSpec>,
}

/// Which anchor map an external-domain adapter family reads.
///
/// The four families that verify against a pinned trust anchor keep separate
/// maps in [`IntakeState`], keyed by network name. A network name alone is not
/// a key: `"mainnet"` denotes an Ethereum sync committee in one map and a
/// Bitcoin checkpoint in another, so every lookup and every vote names the
/// family too.
///
/// WIRING: `src/execution/executor.rs` reaches this type only through
/// `PinnedExternalAnchor::family()`'s return value (`anchor.family()`), never
/// by naming `AnchorFamily` itself, so the call site records the door here
/// instead of leaving the type looking unused from outside this file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AnchorFamily {
    Ethereum,
    Bitcoin,
    Tendermint,
    Da,
    BabylonEots,
    /// Sublinear `PoW` superblock (`NIPoPoW`) genesis and KMZ parameters.
    PoWSuccinct,
    /// `BlockDAG` `PoW` (`PHANTOM-GHOSTDAG`) pruning-point checkpoint and
    /// `k`-cluster parameters.
    Ghostdag,
    /// Leaderless asynchronous BFT (`HoneyBadgerBFT`) epoch committee.
    HoneyBadger,
    /// Chained `HotStuff` BFT epoch validator set.
    HotStuff,
    /// Stake-weighted `Bullshark` round-DAG BFT committee.
    Dag,
    /// Two-epoch `Casper-FFG` checkpoint validator set.
    CasperFfg,
    /// Uncertified three-round `Mysticeti` DAG-BFT committee.
    Mysticeti,
    /// `BitVM2` `PoW` checkpoint, guest program and operator key.
    BitVm,
    /// One epoch's registered stake distribution (`Ouroboros Praos` with
    /// `Mithril` certificates).
    OuroborosEpoch,
    /// Weighted GRANDPA authority set for a Polkadot / Substrate domain.
    Grandpa,
    /// P-Chain validator table of one Avalanche subnet (Warp signers).
    AvalancheSubnet,
    /// The exact spec of a family whose trust anchor travels inline in its
    /// [`AdapterSpec`] (see [`PinnedInlineSpec`]).
    InlineSpec,
}

impl AnchorFamily {
    /// The family's name as it appears in a proposal and in a refusal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ethereum => "ethereum",
            Self::Bitcoin => "bitcoin",
            Self::Tendermint => "tendermint",
            Self::Da => "da",
            Self::BabylonEots => "babylon-eots",
            Self::PoWSuccinct => "pow-succinct",
            Self::Ghostdag => "ghostdag",
            Self::HoneyBadger => "honeybadger",
            Self::HotStuff => "hotstuff",
            Self::Dag => "dag",
            Self::CasperFfg => "casper-ffg",
            Self::Mysticeti => "mysticeti",
            Self::BitVm => "bitvm",
            Self::OuroborosEpoch => "ouroboros-epoch",
            Self::Grandpa => "polkadot-grandpa",
            Self::AvalancheSubnet => "avalanche-subnet",
            Self::InlineSpec => "inline-spec",
        }
    }
}

/// A trust anchor as consensus installs it.
///
/// Until this existed, the four anchor maps in [`IntakeState`] had no writer
/// outside this crate's tests: every anchored adapter was closed on every
/// chain, because "governance pins a committee" named a vote that could not
/// happen. The anchors are inside `external_intake_root`
/// ([`IntakeState::state_digest`] hashes the whole state), so an operator-side
/// RPC or a node-local flag could not have written one without forking the
/// chain: the value is consensus state, and only a block may move it.
///
/// This is the value a `ProposalType::PinExternalAnchor` vote carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinnedExternalAnchor {
    Ethereum(crate::cross_domain::external::ethereum::PinnedCommittee),
    Bitcoin(PinnedBitcoinAnchor),
    Tendermint(crate::cross_domain::external::tendermint::PinnedTendermintAnchor),
    Da(crate::cross_domain::external::da_sampling::PinnedDaCommittee),
    BabylonEots(crate::cross_domain::external::babylon_eots::PinnedBabylonEots),
    /// Genesis and KMZ `(m, k)` parameters for a `NIPoPoW` superblock domain.
    Nipopow(crate::cross_domain::external::nipopow::PinnedNipopowGenesis),
    /// Pruning-point checkpoint and `k`-cluster parameters for a
    /// `PHANTOM-GHOSTDAG` blockDAG domain.
    Ghostdag(crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor),
    /// Epoch committee for a leaderless asynchronous `HoneyBadgerBFT` domain.
    HoneyBadger(crate::cross_domain::external::honeybadger_bft::PinnedHoneyBadgerCommittee),
    /// Epoch validator set for a chained `HotStuff` domain.
    HotStuff(crate::cross_domain::external::hotstuff::PinnedHotStuffCommittee),
    /// Round-DAG committee for a `Bullshark` domain.
    Dag(crate::cross_domain::external::dag_bft::PinnedDagCommittee),
    /// Epoch validator set for a `Casper-FFG` checkpoint domain.
    CasperFfg(crate::cross_domain::external::casper_ffg::PinnedFfgCommittee),
    /// Epoch committee for a `Mysticeti` DAG domain.
    Mysticeti(crate::cross_domain::external::mysticeti_dag::PinnedMysticetiCommittee),
    /// `PoW` checkpoint, guest program and operator key for a `BitVM2` domain.
    BitVm(crate::cross_domain::external::bitvm_covenant::PinnedBitVmAnchor),
    /// One epoch's registered stake distribution for an `Ouroboros Praos`
    /// domain. Keyed by network and epoch: a late certificate of an earlier
    /// epoch is checked against that epoch's signers, not the newest ones.
    OuroborosEpoch(crate::cross_domain::external::ouroboros_mithril::EpochStake),
    /// Weighted authority set (`set_id` and voters) for a GRANDPA domain.
    Grandpa(crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet),
    /// P-Chain validator table and quorum fraction for an Avalanche subnet.
    AvalancheSubnet(crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet),
    /// Digest of the one inline-pinned spec a network may be registered with.
    InlineSpec(PinnedInlineSpec),
}

/// Governance pin for a family whose trust anchor travels inline in its
/// [`AdapterSpec`] (Solana, Chia, Aptos, NEAR, `ChainKey`, multi-prover,
/// STARK rollup, `AuxPoW`, based rollup, Mina, restaking, Simplex, Stellar,
/// TON).
///
/// Without it the registrant chose the validator set, verifying key or
/// quorum slice the adapter then trusts: a domain whose finality is
/// certified by keys its own registrant generated. The pin binds the whole
/// spec, family byte included, so a vote for one family's anchor cannot
/// admit another family's spec on the same network.
///
/// Public: exposed for `IntakeState::pinned_inline_specs` and the
/// `PinnedExternalAnchor::InlineSpec` row, which carry it in state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedInlineSpec {
    /// The verifier family byte of the pinned spec
    /// (`ExternalVerifierFamily as u8`).
    pub family: u8,
    /// `AdapterSpec::inline_spec_pin` of the one spec governance admits.
    pub spec_digest: [u8; 32],
}

impl PinnedExternalAnchor {
    /// Which map this anchor belongs in.
    #[must_use]
    pub const fn family(&self) -> AnchorFamily {
        match self {
            Self::Ethereum(_) => AnchorFamily::Ethereum,
            Self::Bitcoin(_) => AnchorFamily::Bitcoin,
            Self::Tendermint(_) => AnchorFamily::Tendermint,
            Self::Da(_) => AnchorFamily::Da,
            Self::BabylonEots(_) => AnchorFamily::BabylonEots,
            Self::Nipopow(_) => AnchorFamily::PoWSuccinct,
            Self::Ghostdag(_) => AnchorFamily::Ghostdag,
            Self::HoneyBadger(_) => AnchorFamily::HoneyBadger,
            Self::HotStuff(_) => AnchorFamily::HotStuff,
            Self::Dag(_) => AnchorFamily::Dag,
            Self::CasperFfg(_) => AnchorFamily::CasperFfg,
            Self::Mysticeti(_) => AnchorFamily::Mysticeti,
            Self::BitVm(_) => AnchorFamily::BitVm,
            Self::OuroborosEpoch(_) => AnchorFamily::OuroborosEpoch,
            Self::Grandpa(_) => AnchorFamily::Grandpa,
            Self::AvalancheSubnet(_) => AnchorFamily::AvalancheSubnet,
            Self::InlineSpec(_) => AnchorFamily::InlineSpec,
        }
    }

    /// Whether the anchor is a real trust root rather than a placeholder.
    ///
    /// A vote installs a value that is trusted without being proved, so the
    /// cheapest sanity check belongs at proposal time: an all-zero hash or an
    /// empty set is not an anchor, it is the shape of one.
    ///
    /// # Errors
    ///
    /// A message naming the field that is empty.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Ethereum(committee) => {
                if committee.aggregate_pubkey.is_empty() {
                    return Err("the pinned Ethereum committee has no aggregate key".into());
                }
                if committee.next_committee_root == [0u8; 32] {
                    return Err(
                        "the pinned Ethereum committee's next_committee_root is all zeroes".into(),
                    );
                }
            }
            Self::Bitcoin(checkpoint) => {
                if checkpoint.height == 0 {
                    return Err("the pinned Bitcoin checkpoint is at height 0".into());
                }
                if checkpoint.block_hash == [0u8; 32] {
                    return Err("the pinned Bitcoin checkpoint's block hash is all zeroes".into());
                }
            }
            Self::Tendermint(anchor) => {
                if anchor.chain_id.is_empty() {
                    return Err("the pinned Tendermint anchor has no chain id".into());
                }
                if anchor.validator_set_hash == [0u8; 32] {
                    return Err(
                        "the pinned Tendermint anchor's validator-set root is all zeroes".into(),
                    );
                }
            }
            Self::Da(committee) => {
                if committee.members.is_empty() {
                    return Err("the pinned DA committee has no members".into());
                }
            }
            Self::BabylonEots(pinned) => {
                // The pin's own shape check is the whole validation: a pin that
                // does not validate cannot certify a vote, and `PinnedBabylonEots::validate`
                // names the offending field.
                pinned.validate()?;
            }
            Self::Nipopow(genesis) => {
                // A zero field here is not a weak anchor, it is the shape of
                // one: a zero genesis id anchors nothing, a zero target makes
                // every hash a superblock, and `m = 0` / `k = 0` delete the KMZ
                // predicate the proof is supposed to satisfy.
                if genesis.genesis_id == [0u8; 32] {
                    return Err("the pinned NIPoPoW genesis id is all zeroes".into());
                }
                if genesis.pow_target == [0u8; 32] {
                    return Err("the pinned NIPoPoW difficulty target is all zeroes".into());
                }
                if genesis.min_superblocks_m == 0 {
                    return Err("the pinned NIPoPoW superblock count m is zero".into());
                }
                if genesis.min_superblock_level == 0 {
                    return Err("the pinned NIPoPoW superblock level is zero".into());
                }
                if genesis.min_suffix_k == 0 {
                    return Err("the pinned NIPoPoW suffix stability parameter k is zero".into());
                }
            }
            Self::Ghostdag(anchor) => {
                // The same argument as the NIPoPoW pin: a zero field is the
                // shape of an anchor, not a weak one. A zero checkpoint anchors
                // no DAG, `k = 0` deletes the anticone bound the coloring is
                // defined by, and a zero blue depth finalizes the tip itself.
                if anchor.anchor_hash == [0u8; 32] {
                    return Err("the pinned GHOSTDAG checkpoint hash is all zeroes".into());
                }
                if anchor.k == 0 {
                    return Err("the pinned GHOSTDAG anticone parameter k is zero".into());
                }
                if anchor.max_parents == 0 {
                    return Err("the pinned GHOSTDAG parent bound is zero".into());
                }
                if anchor.merge_depth_bound == 0 {
                    return Err("the pinned GHOSTDAG merge-depth bound is zero".into());
                }
                if anchor.required_blue_depth == 0 {
                    return Err("the pinned GHOSTDAG blue confirmation depth is zero".into());
                }
                if anchor.max_target_bits == 0 {
                    return Err("the pinned GHOSTDAG difficulty target is zero".into());
                }
            }
            Self::HoneyBadger(committee) => {
                // The committee's own validator is the whole check: it names
                // the offending field (empty network id, zero genesis, a
                // validator count outside `4..=MAX`, a duplicate id, a key of
                // the wrong length, zero weight). A pin that does not validate
                // cannot certify a single epoch.
                committee.validate().map_err(|e| e.to_string())?;
            }
            // The five committee and covenant families below each own the
            // validator their adapter runs before every verification; a pin
            // that fails it could never certify anything, so it is refused
            // at proposal time with that validator's message.
            Self::HotStuff(committee) => {
                crate::cross_domain::external::hotstuff::validate_pinned_committee(committee)
                    .map_err(|e| e.to_string())?;
            }
            Self::Dag(committee) => {
                crate::cross_domain::external::dag_bft::validate_pinned_committee(committee)
                    .map_err(|e| e.to_string())?;
            }
            Self::CasperFfg(committee) => {
                committee.validate().map_err(|e| e.to_string())?;
            }
            Self::Mysticeti(committee) => {
                committee.validate().map_err(|e| e.to_string())?;
            }
            Self::BitVm(anchor) => {
                anchor.validate().map_err(|e| e.to_string())?;
            }
            Self::OuroborosEpoch(stake) => {
                // An epoch with no signers, or whose stake sums to zero, has
                // no threshold a certificate could clear.
                stake.validate().map_err(|e| e.to_string())?;
            }
            Self::Grandpa(set) => {
                set.validate().map_err(|e| e.to_string())?;
            }
            Self::AvalancheSubnet(subnet) => {
                subnet.validate().map_err(|e| e.to_string())?;
            }
            Self::InlineSpec(pin) => {
                if pin.spec_digest == [0u8; 32] {
                    return Err("the pinned inline spec digest is all zeroes".into());
                }
                if !AdapterSpec::is_inline_pinned_family(pin.family) {
                    return Err(format!(
                        "family byte {} does not carry its anchor inline",
                        pin.family
                    ));
                }
            }
        }
        Ok(())
    }

    /// The anchor's own digest, over a family-tagged encoding.
    ///
    /// A vote that replaces an anchor names the digest it expects to find,
    /// the same shape as `UnfreezeConsensusDomain`'s expected validator-set
    /// hash: without it, a vote taken against one checkpoint could be applied
    /// to whatever occupies the slot when it activates.
    ///
    /// # Errors
    ///
    /// Returns the encoder's message when the anchor cannot be encoded, which
    /// for these types means a `Vec` length the encoder refuses.
    pub fn digest(&self) -> Result<[u8; 32], String> {
        let bytes = bincode::serialize(self).map_err(|e| e.to_string())?;
        Ok(crate::core::hash::hash_fields_bytes(&[
            b"BDLM_EXTERNAL_ANCHOR_V1",
            self.family().as_str().as_bytes(),
            &bytes,
        ]))
    }
}

/// The clock `max_age` measures against at submission: the domain's most
/// recent accepted tip in the adapter's [`TimeUnit`], never lower than the
/// stored registration value (the same high-water-mark rule as the EVM relay's
/// policy clock).
fn live_policy_clock(stored_now: u64, last_accepted_tip: Option<u64>) -> u64 {
    last_accepted_tip.map_or(stored_now, |tip| tip.max(stored_now))
}

/// The domain's accepted clock tip in `time_unit`: the highest `finalized_at`
/// an accepted attestation carries in that unit.
///
/// `record.last_accepted_height` is a block height. It is not a clock for a
/// domain that counts time in seconds, epochs or rounds.
fn accepted_policy_clock_tip(
    reg: &crate::cross_domain::external::registry::DomainRegistration,
    time_unit: TimeUnit,
) -> Option<u64> {
    reg.attestations
        .values()
        .filter(|a| a.time_unit == time_unit)
        .map(|a| a.finalized_at)
        .max()
}

/// The policy one piece of evidence is judged under: the registered policy
/// with its clock replaced by one the registrant does not choose.
///
/// - A domain that counts Unix seconds is read against the block's own time.
///   A challenge window, a trusting period and a future-drift bound then run
///   in real time. The registered `now` stands in only when there is no block
///   (`block_unix_secs` is zero).
/// - Any other unit has no clock on this chain. The clock is the newest
///   finality known in that unit, and evidence that verifies is itself such
///   knowledge: it can be too old, never from the future.
pub(crate) fn clocked_policy(
    registered: &VerificationPolicy,
    reg: Option<&crate::cross_domain::external::registry::DomainRegistration>,
    adapter: &dyn ExternalFinalityAdapter,
    evidence: &RawConsensusEvidence,
    block_unix_secs: u64,
) -> VerificationPolicy {
    let time_unit = adapter.descriptor().time_unit;
    let mut policy = registered.clone();
    if time_unit == TimeUnit::UnixSeconds && block_unix_secs > 0 {
        policy.now = block_unix_secs;
        return policy;
    }
    policy.now = live_policy_clock(
        policy.now,
        reg.and_then(|reg| accepted_policy_clock_tip(reg, time_unit)),
    );
    if time_unit != TimeUnit::UnixSeconds && policy.max_age > 0 {
        let mut ageless = policy.clone();
        ageless.max_age = 0;
        if let Ok(own) = adapter.verify(evidence, &ageless) {
            policy.now = policy.now.max(own.finalized_at);
        }
    }
    policy
}

/// What went wrong at the intake boundary, as distinct from inside the
/// framework registry. The split matters for callers: an `IntakeError` means
/// the request never reached the registry's rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntakeError {
    #[error("no external domain is registered under this key")]
    UnknownDomain,
    #[error("the ethereum adapter needs a BLS verifier and none is installed")]
    MissingBlsVerifier,
    #[error(
        "admission is closed: governance pinned no trust anchor equal to the one named for this network"
    )]
    CommitteeNotPinned,
    #[error(
        "admission failed: the golden sample {}; {passed}/{total} probes passed, failing: {}",
        golden_refusal.as_ref().map_or_else(
            || "verified".to_string(),
            |why| format!("was refused ({why})"),
        ),
        failing.join(", ")
    )]
    AdmissionRefused {
        /// Why the golden sample was refused; none when it verified.
        golden_refusal: Option<String>,
        passed: usize,
        total: usize,
        /// Names of the probes that did not pass, in run order; a refusal
        /// that only counts its failures cannot be diagnosed from a log line.
        failing: Vec<String>,
    },
    #[error("this external family is closed: {0}")]
    FamilyClosed(&'static str),
    #[error("the declared economics reward lying at the routing ceiling")]
    DishonestEconomics,
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    Round(#[from] RoundError),
    #[error("the answer entered the quorum round; the round has not decided yet")]
    RoundPending,
    #[error(
        "a quorum policy on the intake must refuse disputes and low participation; \
         AcceptMostCommon is never for a state root that will be committed to"
    )]
    PermissiveQuorumPolicy,
    #[error("the quorum policy cannot decide safely: {reason}")]
    InvalidQuorumPolicy { reason: &'static str },
    #[error("an agreed quorum round holds no entry that carried the winning claim")]
    MissingCarrier,
    #[error("a prover cannot challenge its own accepted attestation")]
    SelfChallengeForbidden,
    #[error("contradiction proof refused: {reason}")]
    InvalidContradiction { reason: String },
    #[error(transparent)]
    Guard(#[from] IntakeGuardError),
    #[error(
        "a fork to version {version} at height {requested_height} comes before the pinned activation height {pinned_height}"
    )]
    ForkViolatesPinnedSchedule {
        version: u32,
        requested_height: u64,
        pinned_height: u64,
    },
    #[error("the domain already has a fork waiting out its challenge window")]
    PendingForkAlreadyScheduled,
    #[error("the domain has no fork open for challenge")]
    NoPendingForkSchedule,
    #[error("the fork challenge window closed at height {closed_at}")]
    ForkChallengeWindowClosed { closed_at: u64 },
    #[error("refused by the version policy: {0}")]
    Fork(#[from] crate::cross_domain::external::versioning::ForkError),
    #[error(
        "adapter descriptor names consensus family {found}, but the registered spec is bound to {expected}"
    )]
    FamilyBindingMismatch { expected: String, found: String },
    #[error("rollup domain {0:?} is already registered")]
    DuplicateRollupDomain(DomainKey),
    #[error("parent domain {parent_domain:?} holds no attestation at height {l1_height}")]
    UnattestedParentL1Height {
        parent_domain: DomainKey,
        l1_height: u64,
    },
    #[error(transparent)]
    Rollup(#[from] crate::cross_domain::external::rollup_l1::RollupVerifyError),
    #[error("the domain was already frozen for this fault: {fault}")]
    FaultAlreadyJudged { fault: String },
    #[error("only the poster of a rollup domain may retire it")]
    NotTheRollupPoster,
}

/// How many Budlum blocks a scheduled fork waits before it changes the
/// domain's version policy. Inside the window anyone may refute it.
///
/// Public: exposed for the fork-schedule tests in `external_tx`, which wait the
/// window out before activation.
pub(crate) const FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS: u64 = 64;

/// A canonical hard-fork activation an adapter definition pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct PinnedForkRule {
    pub evidence_version: u32,
    pub activation_height: u64,
}

/// An evidence-format fork queued by `ExternalDomainTx::ScheduleFork`,
/// waiting out its challenge window before it reaches the version policy.
///
/// Public: exposed for `IntakeState::pending_fork_schedules`, which carries it in state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingForkSchedule {
    pub proposer: Address,
    pub old_version: u32,
    pub new_version: u32,
    pub fork_height: u64,
    pub grace_heights: u64,
    pub proposed_at_height: u64,
    pub activates_at_height: u64,
}

/// A refutation of a pending fork: finality evidence of the outgoing version
/// strictly past the claimed sunset height (`fork_height + grace_heights`),
/// which shows the old format still finalizes where the proposer said it
/// would not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledForkChallenge {
    pub domain: DomainKey,
    pub refuting_evidence: RawConsensusEvidence,
    pub challenger: Address,
}

/// Verified receipt emitted by [`IntakeState::slash_on_contradiction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContradictionSlashOutcome {
    /// External domain whose attestation was contradicted and frozen.
    pub domain: DomainKey,
    /// Bonded carrier of the withdrawn false attestation.
    pub slashed_prover: Address,
    /// Digest of the withdrawn false attestation.
    pub contradicted_digest: [u8; 32],
    /// External height at which the conflicting finality proofs verified.
    pub height: u64,
    /// Evidence format version shared by both proofs.
    pub evidence_version: u32,
    /// Total collateral slashed from `slashed_prover` (in atoms).
    pub slashed_atoms: u128,
    /// Portion of `slashed_atoms` awarded to the challenger (`<= slashed_atoms`).
    pub challenger_reward_atoms: u128,
}

/// The first prover in arrival order whose entry carries `claim_digest`.
fn first_carrier(
    round: &crate::cross_domain::external::intake_quorum::QuorumRound,
    claim_digest: &[u8; 32],
) -> Option<Address> {
    use subtle::ConstantTimeEq;
    round
        .entries
        .iter()
        .find_map(|e: &RoundEntry| match &e.attestation {
            Some(att) if bool::from(att.claim_digest().ct_eq(claim_digest)) => Some(e.prover),
            _ => None,
        })
}

/// The most seats one quorum round may hold. Rounds are consensus state and
/// are digested on every call, so the seat count must have a bound the
/// operator cannot lift.
const MAX_QUORUM_PARTICIPANTS: usize = 256;

/// Whether `challenge` proves strictly more accumulated work than the
/// `accepted_bits` an attestation was admitted with. A tie is the external
/// chain's own fork, and a fork alone proves no carrier false.
const fn out_works(accepted_bits: u32, challenge: &SecurityBacking) -> bool {
    matches!(
        challenge,
        SecurityBacking::Work { difficulty_bits } if *difficulty_bits > accepted_bits
    )
}

impl IntakeState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a consensus/governance-authorized Ethereum sync committee for
    /// `network`. Only consensus bootstrap or governance may call this;
    /// permissionless domain registration must match the pinned committee.
    #[cfg(test)]
    pub(crate) fn pin_ethereum_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::ethereum::PinnedCommittee,
    ) {
        self.pinned_ethereum_committees
            .insert(network.into(), committee);
    }

    /// Installs or updates the consensus-pinned Bitcoin SPV checkpoint for `network`.
    #[cfg(test)]
    pub(crate) fn pin_bitcoin_anchor(
        &mut self,
        network: impl Into<String>,
        anchor: PinnedBitcoinAnchor,
    ) {
        self.pinned_bitcoin_anchors.insert(network.into(), anchor);
    }

    /// Installs or updates the consensus-pinned Tendermint commit anchor for `network`.
    #[cfg(test)]
    pub(crate) fn pin_tendermint_anchor(
        &mut self,
        network: impl Into<String>,
        anchor: crate::cross_domain::external::tendermint::PinnedTendermintAnchor,
    ) {
        self.pinned_tendermint_anchors
            .insert(network.into(), anchor);
    }

    /// Maximum `ICS-07` trusting window (14 days, strictly below standard
    /// 21-day `CometBFT` staking unbonding) accepted by intake anchor rotation.
    ///
    /// WIRING: consensus ceiling enforced by [`Self::rotate_tendermint_anchor`]
    /// and [`Self::rotate_tendermint_anchor_bisection`].
    pub const MAX_TENDERMINT_TRUSTING_PERIOD_SECS: u64 = 14 * 24 * 60 * 60;

    /// The staking unbonding of a `CometBFT` chain the trusting window above
    /// stays under.
    const TENDERMINT_UNBONDING_PERIOD_SECS: u64 = 21 * 24 * 60 * 60;

    /// Permissionlessly advance a pinned Ethereum sync committee to the next
    /// sequential period using an SSZ Merkle branch (`rotate_committee_with_ssz_branch`)
    /// proving the incoming 512-member BLS12-381 G1 roster opens both the
    /// finalized beacon `state_root` and the pinned `next_committee_root`.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError::CommitteeNotPinned`] if no sync committee is
    /// pinned for `network`, or [`IntakeError::Registry`] if the SSZ branch,
    /// gindex pairing, period sequence, commitment opening, or BLS12-381 G1
    /// pubkey validation fails. State is bit-identical on error.
    pub(crate) fn rotate_ethereum_committee(
        &mut self,
        network: &str,
        payload: &crate::cross_domain::external::ethereum::EthereumSyncRotationPayload,
    ) -> Result<crate::cross_domain::external::ethereum::PinnedCommittee, IntakeError> {
        use crate::cross_domain::external::ethereum::EthereumSyncAdapter;

        let Some(pinned) = self.pinned_ethereum_committees.get(network).cloned() else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let rotation = payload
            .to_ssz_rotation()
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let mut adapter = EthereumSyncAdapter::new(network, Some(pinned), None);
        adapter
            .rotate_committee_with_ssz_branch(&rotation)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let updated = adapter
            .pinned_committee()
            .cloned()
            .ok_or(IntakeError::CommitteeNotPinned)?;

        self.pinned_ethereum_committees
            .insert(network.to_string(), updated.clone());
        for entry in self.entries.values_mut() {
            if let AdapterSpec::EthereumSync {
                network: entry_net,
                committee,
            } = &mut entry.spec
            {
                if entry_net == network {
                    *committee = Some(updated.clone());
                }
            }
        }
        Ok(updated)
    }

    /// Advance a pinned Tendermint light-client anchor across a validator-set
    /// rotation using two-phase cryptographic anchor authentication (`>= 2/3 + 1`
    /// pinned-set commit over `anchor_commit` followed by `ICS-07` skipping or
    /// adjacent commit verification + atomic domain-entry synchronization).
    ///
    /// Because [`crate::cross_domain::external::tendermint::PinnedTendermintAnchor`]
    /// persists `(chain_id, validator_set_hash)` without `next_validators_hash`
    /// or anchor timestamps, accepting an unsigned caller-built checkpoint would
    /// let an attacker supply a forged `next_validators_hash` at `height + 1`
    /// with zero honest signatures or set `trusting_period_secs = u64::MAX`.
    /// Every trusted header field (`height`, `commit_time`, `next_validators_hash`)
    /// is therefore derived exclusively from the verified `anchor_commit`.
    ///
    /// # Errors
    ///
    /// Refuses unpinned networks, chain-id or validator-set mismatches,
    /// out-of-range or expired trusting periods, forged `anchor_commit`s,
    /// insufficient trusted overlap, rollback below finalized domain tips, or
    /// forged `RFC-6962` header proofs.
    ///
    /// WIRING: Light-client Tendermint validator-set rotation advancing `pinned_tendermint_anchors`.
    pub fn rotate_tendermint_anchor(
        &mut self,
        network: &str,
        anchor_commit: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
        update: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
        next_validators_proof: Option<(
            [u8; 32],
            &crate::cross_domain::external::tendermint::Rfc6962Proof,
        )>,
        trusting_period_secs: u64,
        now_unix_secs: u64,
    ) -> Result<crate::cross_domain::external::tendermint::VerifiedTendermintSkip, IntakeError>
    {
        let (pinned, derived_trusted) = self.trusted_tendermint_start(
            network,
            anchor_commit,
            trusting_period_secs,
            now_unix_secs,
        )?;
        let skip = crate::cross_domain::external::tendermint::verify_skipping_commit(
            &derived_trusted,
            update,
            None,
            next_validators_proof,
            now_unix_secs,
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.commit_rotated_tendermint_anchor(network, &pinned.chain_id, &skip, Some(update))?;
        Ok(skip)
    }

    /// Advance a pinned Tendermint light-client anchor across a multi-step
    /// `ICS-07` bisection (`> 1/3` trusted overlap per hop + `>= 2/3 + 1`
    /// target quorum + `RFC-6962` header binding), accepting validator turnover
    /// no single direct skip would accept.
    ///
    /// The walk starts where [`Self::rotate_tendermint_anchor`] starts: at a
    /// commit two thirds of the pinned set signed inside the trusting period.
    /// A hop asks one third of the set only, which is safe while that set can
    /// still be punished, so the age of the set is never the submitter's word.
    ///
    /// # Errors
    ///
    /// Refuses unpinned networks and chain-id or validator-set pin mismatches
    /// with [`IntakeError::CommitteeNotPinned`]; refuses an anchor commit
    /// without the pinned set's quorum or older than the trusting period;
    /// refuses rollback below finalized domain tips; and refuses empty,
    /// oversized, or invalid step lists while leaving state bit-identical.
    ///
    /// WIRING: the production door of `tendermint_bisection::verify_bisection`
    /// (the multi-step ICS-07 surface), advancing `pinned_tendermint_anchors`.
    pub fn rotate_tendermint_anchor_bisection(
        &mut self,
        network: &str,
        anchor_commit: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
        steps: &[crate::cross_domain::external::tendermint::TendermintCommitEvidence],
        trusting_period_secs: u64,
        now_unix_secs: u64,
    ) -> Result<crate::cross_domain::external::tendermint::VerifiedTendermintSkip, IntakeError>
    {
        let (pinned, trusted) = self.trusted_tendermint_start(
            network,
            anchor_commit,
            trusting_period_secs,
            now_unix_secs,
        )?;
        let mut client = crate::cross_domain::external::tendermint::TendermintLightClient::new(
            trusted,
            anchor_commit.block_hash,
            anchor_commit.app_hash,
            crate::cross_domain::external::tendermint::TendermintLightParams {
                trusting_period_secs,
                unbonding_period_secs: Self::TENDERMINT_UNBONDING_PERIOD_SECS,
                max_clock_drift_secs: crate::cross_domain::external::tendermint::MAX_FUTURE_SECONDS,
                max_height_drift: crate::cross_domain::external::tendermint::MAX_HEIGHT_DRIFT,
            },
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let tip = client
            .verify_bisection(steps, now_unix_secs)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.commit_rotated_tendermint_anchor(network, &pinned.chain_id, &tip, steps.last())?;
        Ok(tip)
    }

    /// The pin of `network` and the light-client state a rotation starts
    /// from, read from a commit that pin's set signed and from nothing else.
    fn trusted_tendermint_start(
        &self,
        network: &str,
        anchor_commit: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
        trusting_period_secs: u64,
        now_unix_secs: u64,
    ) -> Result<
        (
            crate::cross_domain::external::tendermint::PinnedTendermintAnchor,
            crate::cross_domain::external::tendermint::TrustedTendermintState,
        ),
        IntakeError,
    > {
        let Some(pinned) = self.pinned_tendermint_anchors.get(network).cloned() else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        Self::validate_tendermint_trusting_period(trusting_period_secs)?;
        if pinned.chain_id != anchor_commit.chain_id {
            return Err(IntakeError::CommitteeNotPinned);
        }
        let trusted = Self::authenticate_tendermint_anchor_commit(
            network,
            &pinned,
            anchor_commit,
            trusting_period_secs,
            now_unix_secs,
        )?;
        Ok((pinned, trusted))
    }

    fn validate_tendermint_trusting_period(trusting_period_secs: u64) -> Result<(), IntakeError> {
        if trusting_period_secs == 0
            || trusting_period_secs > Self::MAX_TENDERMINT_TRUSTING_PERIOD_SECS
        {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                    rule: format!(
                        "Tendermint rotation trusting_period_secs ({trusting_period_secs}) outside 1..={}",
                        Self::MAX_TENDERMINT_TRUSTING_PERIOD_SECS
                    ),
                },
            )));
        }
        Ok(())
    }

    fn authenticate_tendermint_anchor_commit(
        network: &str,
        pinned: &crate::cross_domain::external::tendermint::PinnedTendermintAnchor,
        anchor_commit: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
        trusting_period_secs: u64,
        now_unix_secs: u64,
    ) -> Result<crate::cross_domain::external::tendermint::TrustedTendermintState, IntakeError>
    {
        use subtle::ConstantTimeEq;

        let commit_set_hash = crate::cross_domain::external::tendermint::validator_set_commitment(
            &anchor_commit.validators,
        );
        if !bool::from(commit_set_hash.ct_eq(&pinned.validator_set_hash)) {
            return Err(IntakeError::CommitteeNotPinned);
        }
        let anchor_adapter = TendermintFinalityAdapter::new_pinned(
            network,
            &pinned.chain_id,
            Some(pinned.validator_set_hash),
        );
        let payload = bincode::serialize(anchor_commit).map_err(|e| {
            IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::Malformed {
                    offset: 0,
                    reason: format!("failed to encode Tendermint anchor commit: {e}"),
                },
            ))
        })?;
        let raw = RawConsensusEvidence {
            adapter: anchor_adapter.descriptor().id,
            evidence_version: crate::cross_domain::external::tendermint::EVIDENCE_VERSION,
            network: network.to_string(),
            declared_height: anchor_commit.height,
            declared_root: anchor_commit.app_hash,
            payload,
            submitter: Address::default(),
        };
        let policy = VerificationPolicy {
            min_depth: 1,
            max_age: trusting_period_secs,
            now: now_unix_secs,
            require_slashable: true,
            require_declared_match: true,
        };
        anchor_adapter
            .verify(&raw, &policy)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let age = now_unix_secs.saturating_sub(anchor_commit.commit_time);
        if age >= trusting_period_secs {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::Stale {
                    age,
                    max_age: trusting_period_secs,
                },
            )));
        }
        Ok(
            crate::cross_domain::external::tendermint::TrustedTendermintState {
                chain_id: pinned.chain_id.clone(),
                height: anchor_commit.height,
                time_secs: anchor_commit.commit_time,
                trusting_period_secs,
                validators: anchor_commit.validators.clone(),
                next_validators_hash: anchor_commit.next_validators_hash,
            },
        )
    }

    fn stage_rotated_tendermint_entry(
        &self,
        key: &DomainKey,
        entry: &IntakeEntry,
        (network, chain_id): (&str, &str),
        new_hash: [u8; 32],
        skip: &crate::cross_domain::external::tendermint::VerifiedTendermintSkip,
        final_commit: Option<&crate::cross_domain::external::tendermint::TendermintCommitEvidence>,
    ) -> Result<
        (
            DomainKey,
            AdapterSpec,
            RawConsensusEvidence,
            VerificationPolicy,
            AdmissionReport,
        ),
        IntakeError,
    > {
        if let Some(reg) = self.registry.domain(key) {
            if let Some(last_h) = reg.record.last_accepted_height {
                if skip.height <= last_h {
                    return Err(IntakeError::Registry(RegistryError::Adapter(
                        crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                            rule: format!(
                                "Tendermint anchor rotation target height {} does not advance past finalized domain tip {last_h}",
                                skip.height
                            ),
                        },
                    )));
                }
            }
            if let Some(last_ts) = accepted_policy_clock_tip(reg, TimeUnit::UnixSeconds) {
                if skip.median_time_secs < last_ts
                    || final_commit.is_some_and(|c| c.commit_time < last_ts)
                {
                    return Err(IntakeError::Registry(RegistryError::Adapter(
                        crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                            rule: format!(
                                "Tendermint anchor rotation commit time regresses below finalized domain timestamp {last_ts}"
                            ),
                        },
                    )));
                }
            }
        }
        let Some(commit) = final_commit else {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                    rule:
                        "Tendermint anchor rotation missing terminal commit for registered domain"
                            .to_string(),
                },
            )));
        };
        if new_hash != skip.validator_set_hash {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                    rule: "registered Tendermint domain rotation requires a commit signed by the rotated validator set so readmission golden evidence stays valid".to_string(),
                },
            )));
        }
        let new_spec = AdapterSpec::TendermintCommit {
            network: network.to_string(),
            chain_id: chain_id.to_string(),
            validator_set_hash: Some(new_hash),
        };
        let payload = bincode::serialize(commit).map_err(|e| {
            IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::Malformed {
                    offset: 0,
                    reason: format!("failed to encode rotated Tendermint golden commit: {e}"),
                },
            ))
        })?;
        let new_golden = RawConsensusEvidence {
            adapter: entry.golden.adapter,
            evidence_version: crate::cross_domain::external::tendermint::EVIDENCE_VERSION,
            network: network.to_string(),
            declared_height: commit.height,
            declared_root: commit.app_hash,
            payload,
            submitter: entry.golden.submitter,
        };
        let mut new_policy = entry.policy.clone();
        new_policy.now = new_policy.now.max(commit.commit_time);
        let rebuilt = new_spec.build(None, Some(new_golden.clone()));
        let new_admission = admit(rebuilt.as_ref(), &new_policy);
        if !new_admission.admitted {
            return Err(admission_refused(
                rebuilt.as_ref(),
                &new_golden,
                &new_policy,
                &new_admission,
            ));
        }
        Ok((*key, new_spec, new_golden, new_policy, new_admission))
    }

    /// Rotate the pinned GRANDPA authority set for `network` to the set a
    /// finalized scheduled change commits to, and move every registered
    /// domain of that network onto it.
    ///
    /// `handoff` must be a justification by the currently pinned set whose
    /// target header carries a scheduled change to `set_id + 1` with exactly
    /// `next_authorities`. `next_golden` must be a justification by the new
    /// set: it replaces each domain's golden sample, so readmission and probe
    /// replay keep working after the rotation. The slashable-escrow flag is
    /// inherited; a rotation cannot grant itself backing. Every domain is
    /// staged before any write, so a refusal leaves the state as it was.
    ///
    /// WIRING: production door of `polkadot_grandpa::advance_grandpa_authority_set`
    /// (wired via `ExternalDomainTx::RotateCommittee`).
    ///
    /// # Errors
    ///
    /// [`IntakeError::CommitteeNotPinned`] when no set is installed for
    /// `network`; the adapter's refusal of the handoff; an admission refusal
    /// when `next_golden` does not verify under the new set.
    pub fn rotate_grandpa_authority_set(
        &mut self,
        network: &str,
        handoff: &[u8],
        next_authorities: Vec<crate::cross_domain::external::polkadot_grandpa::GrandpaAuthority>,
        next_golden: &RawConsensusEvidence,
    ) -> Result<crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet, IntakeError>
    {
        let Some(current) = self.pinned_grandpa_sets.get(network).cloned() else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let next = crate::cross_domain::external::polkadot_grandpa::advance_grandpa_authority_set(
            network,
            &current,
            handoff,
            next_authorities,
            current.has_slashable_bond_escrow,
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let mut staged = Vec::new();
        for (key, entry) in &self.entries {
            let AdapterSpec::PolkadotGrandpa {
                network: entry_net, ..
            } = &entry.spec
            else {
                continue;
            };
            if entry_net != network {
                continue;
            }
            if next_golden.adapter != entry.golden.adapter || next_golden.network != network {
                return Err(IntakeError::Registry(RegistryError::Adapter(
                    crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                        rule: "GRANDPA rotation golden names another adapter or network".into(),
                    },
                )));
            }
            let new_spec = AdapterSpec::PolkadotGrandpa {
                network: network.to_string(),
                pinned: Some(next.clone()),
            };
            let rebuilt = new_spec.build(None, Some(next_golden.clone()));
            let mut new_policy = entry.policy.clone();
            new_policy.now = new_policy.now.max(
                crate::cross_domain::external::polkadot_grandpa::justification_round(
                    &next_golden.payload,
                )
                .unwrap_or(0),
            );
            let new_admission = admit(rebuilt.as_ref(), &new_policy);
            if !new_admission.admitted {
                return Err(admission_refused(
                    rebuilt.as_ref(),
                    next_golden,
                    &new_policy,
                    &new_admission,
                ));
            }
            staged.push((*key, new_spec, new_policy, new_admission));
        }
        for (key, new_spec, new_policy, new_admission) in staged {
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.spec = new_spec;
                entry.golden = next_golden.clone();
                entry.policy = new_policy;
                entry.admission = new_admission;
            }
        }
        self.pinned_grandpa_sets
            .insert(network.to_string(), next.clone());
        Ok(next)
    }

    /// Rotate the pinned Avalanche subnet validator table for `network` to
    /// the P-Chain set a finalized Warp header commits to, and move every
    /// registered domain of that network onto it.
    ///
    /// `handoff` must be Warp evidence signed by the currently pinned table
    /// whose header commits to `(next_p_chain_height, hash(next_validators))`.
    /// `next_golden` must verify under the new table: it replaces each
    /// domain's golden sample. The quorum fraction is inherited; a rotation
    /// cannot lower its own threshold. Every domain is staged before any
    /// write, so a refusal leaves the state as it was.
    ///
    /// WIRING: production door of `avalanche_warp::advance_avalanche_pchain_set`
    /// (wired via `ExternalDomainTx::RotateCommittee`).
    ///
    /// # Errors
    ///
    /// [`IntakeError::CommitteeNotPinned`] when no table is installed for
    /// `network`; the adapter's refusal of the handoff; an admission refusal
    /// when `next_golden` does not verify under the new table.
    pub fn rotate_avalanche_subnet(
        &mut self,
        network: &str,
        handoff: &[u8],
        next_p_chain_height: u64,
        next_validators: Vec<
            crate::cross_domain::external::avalanche_warp::AvalancheSubnetValidator,
        >,
        next_golden: &RawConsensusEvidence,
    ) -> Result<crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet, IntakeError>
    {
        let Some(current) = self.pinned_avalanche_subnets.get(network).cloned() else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let next = crate::cross_domain::external::avalanche_warp::advance_avalanche_pchain_set(
            network,
            &current,
            handoff,
            next_p_chain_height,
            next_validators,
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let mut staged = Vec::new();
        for (key, entry) in &self.entries {
            let AdapterSpec::AvalancheWarp {
                network: entry_net, ..
            } = &entry.spec
            else {
                continue;
            };
            if entry_net != network {
                continue;
            }
            if next_golden.adapter != entry.golden.adapter || next_golden.network != network {
                return Err(IntakeError::Registry(RegistryError::Adapter(
                    crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                        rule: "Avalanche rotation golden names another adapter or network".into(),
                    },
                )));
            }
            let new_spec = AdapterSpec::AvalancheWarp {
                network: network.to_string(),
                pinned: Some(next.clone()),
            };
            let rebuilt = new_spec.build(None, Some(next_golden.clone()));
            let new_admission = admit(rebuilt.as_ref(), &entry.policy);
            if !new_admission.admitted {
                return Err(admission_refused(
                    rebuilt.as_ref(),
                    next_golden,
                    &entry.policy,
                    &new_admission,
                ));
            }
            staged.push((*key, new_spec, new_admission));
        }
        for (key, new_spec, new_admission) in staged {
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.spec = new_spec;
                entry.golden = next_golden.clone();
                entry.admission = new_admission;
            }
        }
        self.pinned_avalanche_subnets
            .insert(network.to_string(), next.clone());
        Ok(next)
    }

    fn commit_rotated_tendermint_anchor(
        &mut self,
        network: &str,
        chain_id: &str,
        skip: &crate::cross_domain::external::tendermint::VerifiedTendermintSkip,
        final_commit: Option<&crate::cross_domain::external::tendermint::TendermintCommitEvidence>,
    ) -> Result<(), IntakeError> {
        let new_hash = skip.next_validators_hash.unwrap_or(skip.validator_set_hash);
        let mut staged_updates = Vec::new();

        for (key, entry) in &self.entries {
            let AdapterSpec::TendermintCommit {
                network: entry_net,
                chain_id: entry_chain,
                ..
            } = &entry.spec
            else {
                continue;
            };
            if entry_net != network || entry_chain != chain_id {
                continue;
            }
            staged_updates.push(self.stage_rotated_tendermint_entry(
                key,
                entry,
                (network, chain_id),
                new_hash,
                skip,
                final_commit,
            )?);
        }

        for (key, new_spec, new_golden, new_policy, new_admission) in staged_updates {
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.spec = new_spec;
                entry.golden = new_golden;
                entry.policy = new_policy;
                entry.admission = new_admission;
            }
        }
        self.pinned_tendermint_anchors.insert(
            network.to_string(),
            crate::cross_domain::external::tendermint::PinnedTendermintAnchor {
                chain_id: chain_id.to_string(),
                validator_set_hash: new_hash,
            },
        );
        Ok(())
    }

    /// Installs or updates the consensus-pinned modular DA committee for `network`.
    #[cfg(test)]
    pub(crate) fn pin_da_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::da_sampling::PinnedDaCommittee,
    ) {
        self.pinned_da_committees.insert(network.into(), committee);
    }

    /// Installs or updates the consensus-pinned `HotStuff` epoch committee for `network`.
    #[cfg(test)]
    pub(crate) fn pin_hotstuff_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::hotstuff::PinnedHotStuffCommittee,
    ) {
        self.pinned_hotstuff_committees
            .insert(network.into(), committee);
    }

    /// Installs or updates the consensus-pinned Bullshark DAG-BFT committee for `network`.
    #[cfg(test)]
    pub(crate) fn pin_dag_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::dag_bft::PinnedDagCommittee,
    ) {
        self.pinned_dag_committees.insert(network.into(), committee);
    }

    /// Installs or updates the consensus-pinned `Casper-FFG` epoch committee for `network`.
    #[cfg(test)]
    pub(crate) fn pin_casper_ffg_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::casper_ffg::PinnedFfgCommittee,
    ) {
        self.pinned_casper_ffg_committees
            .insert(network.into(), committee);
    }

    /// Installs or updates the consensus-pinned `Mysticeti` `DAG` committee for `network`.
    #[cfg(test)]
    pub(crate) fn pin_mysticeti_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::mysticeti_dag::PinnedMysticetiCommittee,
    ) {
        self.pinned_mysticeti_committees
            .insert(network.into(), committee);
    }

    /// Installs or updates the consensus-pinned `BitVM2` `PoW` covenant anchor for `network`.
    #[cfg(test)]
    pub(crate) fn pin_bitvm_anchor(
        &mut self,
        network: impl Into<String>,
        anchor: crate::cross_domain::external::bitvm_covenant::PinnedBitVmAnchor,
    ) {
        self.pinned_bitvm_anchors.insert(network.into(), anchor);
    }

    /// Installs or updates the consensus-pinned Babylon EOTS epoch-key table
    /// for `network`. WIRING: governance/genesis EOTS pin paired with
    /// `register_domain`'s admission and `adjudicate_babylon_eots_equivocation`.
    #[cfg(test)]
    pub(crate) fn pin_babylon_eots_anchor(
        &mut self,
        network: impl Into<String>,
        pinned: crate::cross_domain::external::babylon_eots::PinnedBabylonEots,
    ) {
        self.pinned_babylon_eots_anchors
            .insert(network.into(), pinned);
    }

    /// Installs or updates the consensus-pinned `NIPoPoW` genesis anchor and
    /// KMZ parameters for `network`. WIRING: genesis/test initializer; the
    /// production door is `GovernanceAction::PinExternalAnchor` ->
    /// [`Self::install_pinned_anchor`].
    #[cfg(test)]
    pub(crate) fn pin_nipopow_genesis(
        &mut self,
        network: impl Into<String>,
        genesis: crate::cross_domain::external::nipopow::PinnedNipopowGenesis,
    ) {
        self.pinned_nipopow_genesis.insert(network.into(), genesis);
    }

    /// Installs the `NIPoPoW` pin for `network` only if it is a real trust root.
    ///
    /// `pin_nipopow_genesis` is the raw setter a genesis/test initializer uses;
    /// this is the checked door for anything that reaches the pin from a value
    /// it did not itself construct. A zeroed genesis id, a zero difficulty
    /// target, or `m = 0` / `k = 0` is the *shape* of an anchor with none of
    /// its force, and installing one would silently delete the KMZ predicate
    /// every proof against it is supposed to satisfy.
    ///
    /// # Errors
    ///
    /// The named zero field.
    fn install_nipopow_genesis(
        &mut self,
        network: impl Into<String>,
        genesis: crate::cross_domain::external::nipopow::PinnedNipopowGenesis,
    ) -> Result<(), String> {
        PinnedExternalAnchor::Nipopow(genesis.clone()).validate()?;
        self.pinned_nipopow_genesis.insert(network.into(), genesis);
        Ok(())
    }

    /// Installs or updates the consensus-pinned `PHANTOM-GHOSTDAG` checkpoint
    /// and `k`-cluster parameters for `network`. WIRING: genesis/test
    /// initializer; the production door is
    /// `GovernanceAction::PinExternalAnchor` -> [`Self::install_pinned_anchor`].
    #[cfg(test)]
    pub(crate) fn pin_ghostdag_anchor(
        &mut self,
        network: impl Into<String>,
        anchor: crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor,
    ) {
        self.pinned_ghostdag_anchors.insert(network.into(), anchor);
    }

    /// Installs the stake distribution of `stake.epoch` for `network` only if
    /// it can certify anything and does not move the network's epochs back.
    ///
    /// # Errors
    ///
    /// The named defect.
    fn install_ouroboros_epoch(
        &mut self,
        network: &str,
        stake: crate::cross_domain::external::ouroboros_mithril::EpochStake,
    ) -> Result<(), String> {
        PinnedExternalAnchor::OuroborosEpoch(stake.clone()).validate()?;
        // Epochs move forward. Pinning an older epoch than the newest one
        // would rewrite a distribution certificates were already checked
        // against while the vote's own readback named another epoch.
        if let Some(newest) = self
            .pinned_ouroboros_epochs
            .get(network)
            .and_then(|epochs| epochs.keys().next_back())
        {
            if stake.epoch < *newest {
                return Err(format!(
                    "epoch {} is older than the newest pinned epoch {newest}",
                    stake.epoch
                ));
            }
        }
        self.pin_ouroboros_epoch(network, stake);
        Ok(())
    }

    /// Installs the `Ouroboros Praos` stake distribution of `stake.epoch` for
    /// `network`. WIRING: genesis/test initializer; the production door is
    /// `GovernanceAction::PinExternalAnchor` -> [`Self::install_pinned_anchor`].
    pub(crate) fn pin_ouroboros_epoch(
        &mut self,
        network: impl Into<String>,
        stake: crate::cross_domain::external::ouroboros_mithril::EpochStake,
    ) {
        self.pinned_ouroboros_epochs
            .entry(network.into())
            .or_default()
            .insert(stake.epoch, stake);
    }

    /// The pinned stake distribution of `network`'s `epoch`, if one is.
    #[must_use]
    fn pinned_ouroboros_epoch(
        &self,
        network: &str,
        epoch: u64,
    ) -> Option<&crate::cross_domain::external::ouroboros_mithril::EpochStake> {
        self.pinned_ouroboros_epochs.get(network)?.get(&epoch)
    }

    /// Installs the GHOSTDAG pin for `network` only if it is a real trust root.
    ///
    /// The raw setter above takes whatever it is given; this is the checked
    /// door for a value the caller did not construct itself. A zero checkpoint
    /// hash, `k = 0`, a zero parent or merge-depth bound, a zero blue depth, or
    /// a zero difficulty target is the shape of an anchor with none of its
    /// force, and installing one would delete the invariant it names.
    ///
    /// # Errors
    ///
    /// The named zero field.
    fn install_ghostdag_anchor(
        &mut self,
        network: impl Into<String>,
        anchor: crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor,
    ) -> Result<(), String> {
        PinnedExternalAnchor::Ghostdag(anchor.clone()).validate()?;
        self.pinned_ghostdag_anchors.insert(network.into(), anchor);
        Ok(())
    }

    /// Installs the `HoneyBadgerBFT` committee for `network` only if it is a
    /// real trust root.
    ///
    /// # Errors
    ///
    /// The committee's own verdict, naming the offending field.
    fn install_honeybadger_committee(
        &mut self,
        network: impl Into<String>,
        committee: crate::cross_domain::external::honeybadger_bft::PinnedHoneyBadgerCommittee,
    ) -> Result<(), String> {
        PinnedExternalAnchor::HoneyBadger(committee.clone()).validate()?;
        self.pinned_honeybadger_committees
            .insert(network.into(), committee);
        Ok(())
    }

    /// Installs or replaces a family's trust anchor for `network`.
    ///
    /// The consensus door: `GovernanceAction::PinExternalAnchor` in block
    /// execution is the only production caller. The four `pin_*` helpers above
    /// remain the genesis/test initializers; anything that can be reached from
    /// an operator RPC or a node-local flag would fork the chain, because these
    /// maps are inside `state_digest`. Every committee, checkpoint and covenant
    /// anchor map that `register_domain` reads has a variant here.
    pub fn install_pinned_anchor(&mut self, network: &str, anchor: PinnedExternalAnchor) {
        match anchor {
            PinnedExternalAnchor::Ethereum(committee) => {
                self.pinned_ethereum_committees
                    .insert(network.to_string(), committee);
            }
            PinnedExternalAnchor::Bitcoin(checkpoint) => {
                self.pinned_bitcoin_anchors
                    .insert(network.to_string(), checkpoint);
            }
            PinnedExternalAnchor::Tendermint(anchor) => {
                self.pinned_tendermint_anchors
                    .insert(network.to_string(), anchor);
            }
            PinnedExternalAnchor::Da(committee) => {
                self.pinned_da_committees
                    .insert(network.to_string(), committee);
            }
            PinnedExternalAnchor::BabylonEots(pinned) => {
                self.pinned_babylon_eots_anchors
                    .insert(network.to_string(), pinned);
            }
            PinnedExternalAnchor::Nipopow(genesis) => {
                // Defense in depth: route through the checked install door so a
                // malformed pin can never overwrite an installed root even if a
                // caller skipped pre-validation.
                if let Err(err) = self.install_nipopow_genesis(network, genesis) {
                    tracing::error!(
                        network,
                        %err,
                        "refused to install malformed NIPoPoW genesis pin"
                    );
                }
            }
            PinnedExternalAnchor::Ghostdag(anchor) => {
                if let Err(err) = self.install_ghostdag_anchor(network, anchor) {
                    tracing::error!(
                        network,
                        %err,
                        "refused to install malformed GHOSTDAG anchor pin"
                    );
                }
            }
            PinnedExternalAnchor::OuroborosEpoch(stake) => {
                if let Err(err) = self.install_ouroboros_epoch(network, stake) {
                    tracing::error!(
                        network,
                        %err,
                        "refused to install Ouroboros epoch stake pin"
                    );
                }
            }
            PinnedExternalAnchor::Grandpa(set) => {
                if let Err(err) = set.validate() {
                    tracing::error!(
                        network,
                        %err,
                        "refused to install malformed GRANDPA authority set pin"
                    );
                    return;
                }
                self.pinned_grandpa_sets.insert(network.to_string(), set);
            }
            PinnedExternalAnchor::AvalancheSubnet(subnet) => {
                if let Err(err) = subnet.validate() {
                    tracing::error!(
                        network,
                        %err,
                        "refused to install malformed Avalanche subnet validator pin"
                    );
                    return;
                }
                self.pinned_avalanche_subnets
                    .insert(network.to_string(), subnet);
            }
            PinnedExternalAnchor::InlineSpec(pin) => {
                if let Err(err) = PinnedExternalAnchor::InlineSpec(pin.clone()).validate() {
                    tracing::error!(network, %err, "refused to install malformed inline spec pin");
                    return;
                }
                self.pinned_inline_specs.insert(network.to_string(), pin);
            }
            PinnedExternalAnchor::HoneyBadger(committee) => {
                if let Err(err) = self.install_honeybadger_committee(network, committee) {
                    tracing::error!(
                        network,
                        %err,
                        "refused to install malformed HoneyBadgerBFT committee pin"
                    );
                }
            }
            anchor @ (PinnedExternalAnchor::HotStuff(_)
            | PinnedExternalAnchor::Dag(_)
            | PinnedExternalAnchor::CasperFfg(_)
            | PinnedExternalAnchor::Mysticeti(_)
            | PinnedExternalAnchor::BitVm(_)) => {
                // Defense in depth, as for the families above: a malformed
                // pin never overwrites an installed root.
                if let Err(err) = anchor.validate() {
                    tracing::error!(
                        network,
                        family = anchor.family().as_str(),
                        %err,
                        "refused to install malformed external anchor pin"
                    );
                    return;
                }
                let network = network.to_string();
                match anchor {
                    PinnedExternalAnchor::HotStuff(committee) => {
                        self.pinned_hotstuff_committees.insert(network, committee);
                    }
                    PinnedExternalAnchor::Dag(committee) => {
                        self.pinned_dag_committees.insert(network, committee);
                    }
                    PinnedExternalAnchor::CasperFfg(committee) => {
                        self.pinned_casper_ffg_committees.insert(network, committee);
                    }
                    PinnedExternalAnchor::Mysticeti(committee) => {
                        self.pinned_mysticeti_committees.insert(network, committee);
                    }
                    PinnedExternalAnchor::BitVm(anchor) => {
                        self.pinned_bitvm_anchors.insert(network, anchor);
                    }
                    _ => {}
                }
            }
        }
    }

    /// The anchor installed for `family` on `network`, if any.
    ///
    /// WIRING: the production door is `pinned_anchor_digest` in this file,
    /// which `src/execution/executor.rs` calls; this lookup is its shared
    /// implementation (also exercised directly by this file's tests), not a
    /// second entry point.
    #[must_use]
    pub fn pinned_anchor(
        &self,
        family: AnchorFamily,
        network: &str,
    ) -> Option<PinnedExternalAnchor> {
        match family {
            AnchorFamily::Ethereum => self
                .pinned_ethereum_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Ethereum),
            AnchorFamily::Bitcoin => self
                .pinned_bitcoin_anchors
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Bitcoin),
            AnchorFamily::Tendermint => self
                .pinned_tendermint_anchors
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Tendermint),
            AnchorFamily::Da => self
                .pinned_da_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Da),
            AnchorFamily::BabylonEots => self
                .pinned_babylon_eots_anchors
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::BabylonEots),
            AnchorFamily::PoWSuccinct => self
                .pinned_nipopow_genesis
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Nipopow),
            AnchorFamily::Ghostdag => self
                .pinned_ghostdag_anchors
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Ghostdag),
            AnchorFamily::HoneyBadger => self
                .pinned_honeybadger_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::HoneyBadger),
            AnchorFamily::HotStuff => self
                .pinned_hotstuff_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::HotStuff),
            AnchorFamily::Dag => self
                .pinned_dag_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Dag),
            AnchorFamily::CasperFfg => self
                .pinned_casper_ffg_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::CasperFfg),
            AnchorFamily::Mysticeti => self
                .pinned_mysticeti_committees
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Mysticeti),
            AnchorFamily::BitVm => self
                .pinned_bitvm_anchors
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::BitVm),
            // A Cardano slot is keyed by epoch as well as network: the anchor a
            // network-keyed lookup names is the newest pinned epoch, which is
            // what the next vote must name as the one it expected and what a
            // new certificate answers to. An older certificate is checked
            // with the exact `pinned_ouroboros_epoch`.
            AnchorFamily::OuroborosEpoch => self
                .pinned_ouroboros_epochs
                .get(network)
                .and_then(|epochs| epochs.values().next_back())
                .cloned()
                .map(PinnedExternalAnchor::OuroborosEpoch),
            AnchorFamily::Grandpa => self
                .pinned_grandpa_sets
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::Grandpa),
            AnchorFamily::AvalancheSubnet => self
                .pinned_avalanche_subnets
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::AvalancheSubnet),
            AnchorFamily::InlineSpec => self
                .pinned_inline_specs
                .get(network)
                .cloned()
                .map(PinnedExternalAnchor::InlineSpec),
        }
    }

    /// The digest of the anchor installed for `family` on `network`.
    ///
    /// `None` means the slot is empty. The executor compares this against the
    /// `expected_previous` a vote named before it installs a replacement.
    ///
    /// # Errors
    ///
    /// The encoder's message when the installed anchor cannot be encoded.
    pub fn pinned_anchor_digest(
        &self,
        family: AnchorFamily,
        network: &str,
    ) -> Result<Option<[u8; 32]>, String> {
        self.pinned_anchor(family, network)
            .map(|anchor| anchor.digest())
            .transpose()
    }

    /// Drives the registry clock from the block-import path. Called on every
    /// committed block; monotonicity is the registry's own rule. The quorum
    /// round sweep rides the same clock: rounds nobody finished are swept on
    /// the same schedule everywhere, or the digests diverge.
    pub fn on_block_committed(&mut self, height: u64) {
        self.registry.set_height(height);
        self.activate_matured_fork_schedules();
        self.quorum.sweep(height);
        self.guard.sweep(height);
    }

    /// Registers an external domain end to end: build the adapter from its
    /// spec, run admission, and hand the passing report to the framework
    /// registry. One entry point, so a domain cannot exist in the registry
    /// without a rebuildable adapter spec beside it.
    ///
    /// # Errors
    ///
    /// [`IntakeError::AdmissionRefused`] when the self-test does not pass,
    /// [`IntakeError::MissingBlsVerifier`] when the spec needs pairing crypto
    /// the node did not install, and any [`RegistryError`] the framework
    /// refuses with.
    pub fn register_domain(
        &mut self,
        request: RegistrationRequest,
        bls: Option<Box<dyn BlsVerifier>>,
    ) -> Result<DomainKey, IntakeError> {
        self.check_registration(&request, bls.as_deref())?;
        let (admission, _) = Self::examine(&request, bls)?;
        self.seat_examined(request, admission)
    }

    /// Everything that refuses a registration without looking at its
    /// evidence. The exam costs a verification per probe and a refused
    /// transaction pays nothing, so it is asked first.
    pub(crate) fn check_registration(
        &self,
        request: &RegistrationRequest,
        bls: Option<&dyn BlsVerifier>,
    ) -> Result<(), IntakeError> {
        let RegistrationRequest {
            spec,
            economics,
            versions,
            bond_atoms,
            golden,
            ..
        } = request;
        if matches!(spec, AdapterSpec::EthereumSync { .. }) && bls.is_none() {
            return Err(IntakeError::MissingBlsVerifier);
        }
        if matches!(spec, AdapterSpec::EthereumSync { .. })
            && bls.is_some_and(BlsVerifier::sync_committee_closed)
        {
            return Err(IntakeError::CommitteeNotPinned);
        }
        // EthereumSync admission requires a consensus/governance-pinned sync
        // committee for the target network; a permissionless registrant may not
        // supply its own aggregate key and certify its own Ethereum finality.
        if let AdapterSpec::EthereumSync { network, committee } = spec {
            let Some(pinned) = self.pinned_ethereum_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            let Some(requested) = committee else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if requested != pinned {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // ZkVm admission needs the pinned
        // program and chain - canonical-set membership alone attested
        // anything the prover's inputs named.
        if let AdapterSpec::ZkVm {
            program_hash,
            chain_id,
            ..
        } = spec
        {
            if program_hash.is_none() || chain_id.is_none() {
                return Err(IntakeError::CommitteeNotPinned);
            }
            // The adapter refuses its golden sample for the same reason, but
            // only after it read a proof no transaction can hold.
            return Err(IntakeError::FamilyClosed(
                "its proof does not bind the chain it was made for; register the network as a \
                 zk domain (`SettlementTx::RegisterDomain`) instead",
            ));
        }
        // BitcoinSpv admission requires a governance-pinned checkpoint for `network`
        // so a permissionless registrant cannot install a low-work regtest anchor.
        if let AdapterSpec::BitcoinSpv { network, anchor } = spec {
            let Some(pinned) = self.pinned_bitcoin_anchors.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if anchor.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // TendermintCommit admission requires both a non-empty chain_id and a
        // governance-pinned validator_set_hash so an attacker cannot self-sign
        // an arbitrary commit with freshly generated Ed25519 keys.
        if let AdapterSpec::TendermintCommit {
            network,
            chain_id,
            validator_set_hash,
        } = spec
        {
            if chain_id.trim().is_empty() {
                return Err(IntakeError::CommitteeNotPinned);
            }
            let Some(pinned) = self.pinned_tendermint_anchors.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if pinned.chain_id != *chain_id
                || pinned.validator_set_hash == [0u8; 32]
                || *validator_set_hash != Some(pinned.validator_set_hash)
            {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // DataAvailability admission requires a governance-pinned namespace and
        // slashable attestation committee for `network`.
        if let AdapterSpec::DataAvailability { network, committee } = spec {
            let Some(pinned) = self.pinned_da_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if committee.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // HotStuffQc admission requires a governance-pinned epoch validator set.
        if let AdapterSpec::HotStuffQc { network, committee } = spec {
            let Some(pinned) = self.pinned_hotstuff_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if committee.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // DagCertificate admission requires a governance-pinned round-DAG committee.
        if let AdapterSpec::DagCertificate { network, committee } = spec {
            let Some(pinned) = self.pinned_dag_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if committee.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // CasperFfg admission requires a governance-pinned epoch committee.
        if let AdapterSpec::CasperFfg { network, committee } = spec {
            let Some(pinned) = self.pinned_casper_ffg_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if committee.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // MysticetiDag admission requires a governance-pinned epoch committee.
        if let AdapterSpec::MysticetiDag { network, committee } = spec {
            let Some(pinned) = self.pinned_mysticeti_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if committee.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // BitVmCovenant admission requires a governance-pinned PoW + program anchor.
        if let AdapterSpec::BitVmCovenant { network, anchor } = spec {
            let Some(pinned) = self.pinned_bitvm_anchors.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if anchor.as_ref() != Some(pinned) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // BabylonEots admission requires a governance-pinned epoch-key table and
        // Bitcoin weak-subjectivity anchor for `network`; a permissionless
        // registrant cannot announce its own EOTS keys and certify finality.
        if let AdapterSpec::BabylonEots { network, pinned } = spec {
            let Some(installed) = self.pinned_babylon_eots_anchors.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if pinned.as_ref() != Some(installed) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // NipopowSuperblock admission requires a governance-pinned genesis and
        // KMZ `(m, k)` set for `network`, and the spec must carry exactly that
        // pin: a registrant may not bring its own genesis and certify the
        // superblock proof against it.
        if let AdapterSpec::NipopowSuperblock { network, genesis } = spec {
            let Some(installed) = self.pinned_nipopow_genesis.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if genesis.as_ref() != Some(installed) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // Ghostdag admission requires a governance-pinned pruning-point
        // checkpoint and `k`-cluster parameters for `network`, echoed exactly
        // by the spec: a registrant that could choose its own checkpoint could
        // start the DAG wherever it liked, and one that could widen `k` would
        // be choosing how much parallelism its own coloring must survive.
        if let AdapterSpec::Ghostdag { network, anchor } = spec {
            let Some(installed) = self.pinned_ghostdag_anchors.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if anchor.as_ref() != Some(installed) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // HoneyBadgerBFT admission requires a governance-pinned epoch
        // committee for `network`, echoed exactly by the spec: an asynchronous
        // ACS certificate is a theorem about whoever signed it, so a
        // registrant that could bring its own validator table would be
        // certifying its own quorum.
        if let AdapterSpec::HoneyBadgerBft { network, committee } = spec {
            let Some(installed) = self.pinned_honeybadger_committees.get(network) else {
                return Err(IntakeError::CommitteeNotPinned);
            };
            if committee.as_ref() != Some(installed) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // A Cardano spec carries its epochs' stake tables inline, and each one
        // must be the table governance pinned for that network and epoch: a
        // registrant that brought its own table would be choosing the quorum
        // its own Mithril certificates have to clear.
        if let AdapterSpec::OuroborosMithril {
            network,
            pinned: Some(pin),
        } = spec
        {
            let all_installed = pin
                .epochs
                .iter()
                .all(|stake| self.pinned_ouroboros_epoch(network, stake.epoch) == Some(stake));
            if !all_installed {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // A GRANDPA spec carries its authority set inline, and it must be the
        // set governance installed for that network.
        if let AdapterSpec::PolkadotGrandpa {
            network,
            pinned: Some(pin),
        } = spec
        {
            if self.pinned_grandpa_sets.get(network) != Some(pin) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // The same rule for an Avalanche subnet's P-Chain validator table.
        if let AdapterSpec::AvalancheWarp {
            network,
            pinned: Some(pin),
        } = spec
        {
            if self.pinned_avalanche_subnets.get(network) != Some(pin) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // Fail-closed admission for inline-pinned adapter families: each of
        // these variants carries its governance anchor in the spec itself, and
        // an omitted anchor is the closed admission state refused at the door.
        if matches!(
            spec,
            AdapterSpec::SolanaTowerBft { pinned: None, .. }
                | AdapterSpec::PoSpaceVdf { pinned: None, .. }
                | AdapterSpec::AptosJolteonBft { pinned: None, .. }
                | AdapterSpec::NearDoomslugBft { pinned: None, .. }
                | AdapterSpec::ChainKeyNiDkg { pinned: None, .. }
                | AdapterSpec::HeterogeneousMultiProver { pinned: None, .. }
                | AdapterSpec::StarkValidityRollup { pinned: None, .. }
                | AdapterSpec::AuxPowPop { pinned: None, .. }
                | AdapterSpec::BasedPreconf { pinned: None, .. }
                | AdapterSpec::MinaSuccinctRecursive { pinned: None, .. }
                | AdapterSpec::OuroborosMithril { pinned: None, .. }
                | AdapterSpec::RestakingAvs { pinned: None, .. }
                | AdapterSpec::SimplexBft { pinned: None, .. }
                | AdapterSpec::StellarScp { pinned: None, .. }
                | AdapterSpec::TonCatchainBft { pinned: None, .. }
                | AdapterSpec::PolkadotGrandpa { pinned: None, .. }
                | AdapterSpec::AvalancheWarp { pinned: None, .. }
        ) {
            return Err(IntakeError::CommitteeNotPinned);
        }
        // An inline anchor is the registrant's word until governance pinned
        // the same spec for this network: the registrant would otherwise pick
        // the keys that certify its own domain's finality.
        if let Some(pin) = spec.inline_spec_pin() {
            let pin = pin.map_err(|_| IntakeError::CommitteeNotPinned)?;
            if self.pinned_inline_specs.get(spec.network()) != Some(&pin) {
                return Err(IntakeError::CommitteeNotPinned);
            }
        }
        // Economics under which lying pays are refused at the door. The
        // framework checks the bond amount; whether the fee/penalty shape
        // rewards honesty is a question only the intake asks, because the
        // framework cannot know the chain's stance on it.
        if !honesty_is_cheaper_across_the_range(economics) {
            return Err(IntakeError::DishonestEconomics);
        }
        // A name already taken, a version policy that does not fit, a bond
        // too small: the registry's own refusals, ahead of the exam.
        self.registry.check_seat(
            spec.network(),
            &spec.build(None, None).descriptor(),
            economics,
            versions,
            golden.evidence_version,
            *bond_atoms,
        )?;
        Ok(())
    }

    /// The admission exam of `request`, once, with what it observed.
    pub(crate) fn examine(
        request: &RegistrationRequest,
        bls: Option<Box<dyn BlsVerifier>>,
    ) -> Result<(AdmissionReport, crate::crypto::facts::CryptoFacts), IntakeError> {
        let adapter = request.spec.build(bls, Some(request.golden.clone()));
        let (admission, observed) = admit_observed(adapter.as_ref(), &request.policy);
        if !admission.admitted {
            return Err(admission_refused(
                adapter.as_ref(),
                &request.golden,
                &request.policy,
                &admission,
            ));
        }
        Ok((admission, observed))
    }

    /// Seat a domain whose exam passed.
    pub(crate) fn seat_examined(
        &mut self,
        request: RegistrationRequest,
        admission: AdmissionReport,
    ) -> Result<DomainKey, IntakeError> {
        let RegistrationRequest {
            spec,
            policy,
            economics,
            versions,
            bond_atoms,
            poster,
            golden,
        } = request;
        let descriptor = spec.build(None, Some(golden.clone())).descriptor();
        // The spec variant, not the adapter's own descriptor, decides which
        // family is admitted: a drifted descriptor naming another family
        // would have the finality policy price the wrong risk.
        spec.check_family_binding(&descriptor)?;
        let key = self.registry.register(
            spec.network(),
            descriptor,
            economics,
            versions,
            &admission,
            bond_atoms,
            poster,
        )?;
        self.quorum.forget(&key);
        self.pending_fork_schedules.remove(&key);
        self.entries.insert(
            key,
            IntakeEntry {
                spec,
                policy,
                admission,
                golden,
                registrant: poster,
            },
        );
        Ok(key)
    }

    /// Submits evidence for a registered domain. The adapter is rebuilt from
    /// the stored spec on every call: stateless by construction, so restart
    /// and replay cannot diverge from live operation.
    ///
    /// A domain with a quorum policy takes the round path instead: the
    /// evidence is verified the same way, but the verdict enters the round
    /// for its height rather than the attestation book, and nothing is
    /// committed until the round decides. The single-submission path stays
    /// for domains without a policy - a proven domain does not need votes,
    /// and forcing it through rounds would be theatre.
    ///
    /// # Errors
    ///
    /// [`IntakeError::UnknownDomain`] when nothing is registered under the
    /// key the evidence derives, and every refusal the framework registry
    /// can produce. On the quorum path, adapter refusals are folded into the
    /// round as answers rather than returned - a refusal there is a vote,
    /// not an error - and only round-boundary problems ([`RoundError`])
    /// surface.
    ///
    /// Convenience: the door outside a block. A transaction takes the
    /// crate's own `submit_evidence_at`, which carries the block time.
    pub fn submit_evidence(
        &mut self,
        evidence: &RawConsensusEvidence,
        bls: Option<Box<dyn BlsVerifier>>,
    ) -> Result<FinalityAttestation, IntakeError> {
        self.submit_evidence_at(evidence, bls, 0)
    }

    /// [`Self::submit_evidence`] inside a block whose time is `block_unix_secs`.
    pub(crate) fn submit_evidence_at(
        &mut self,
        evidence: &RawConsensusEvidence,
        bls: Option<Box<dyn BlsVerifier>>,
        block_unix_secs: u64,
    ) -> Result<FinalityAttestation, IntakeError> {
        let key = DomainKey::from_parts(&evidence.adapter, &evidence.network);
        let Some(entry) = self.entries.get(&key) else {
            return Err(IntakeError::UnknownDomain);
        };
        let local_height = self.registry.height();
        self.guard.check_submission(&key, local_height)?;
        if matches!(entry.spec, AdapterSpec::EthereumSync { .. }) && bls.is_none() {
            return Err(IntakeError::MissingBlsVerifier);
        }
        if matches!(entry.spec, AdapterSpec::EthereumSync { .. })
            && bls.as_ref().is_some_and(|v| v.sync_committee_closed())
        {
            return Err(IntakeError::CommitteeNotPinned);
        }
        let adapter = entry.spec.build(bls, None);
        let policy = clocked_policy(
            &entry.policy,
            self.registry.domain(&key),
            adapter.as_ref(),
            evidence,
            block_unix_secs,
        );
        if self.quorum.policy_of(&key).is_some() {
            // When the round takes the answer without deciding yet, refuse with a
            // named state rather than inventing a partial attestation; RPC reports
            // the round state through `bud_getExternalQuorumRound`.
            return self
                .submit_to_round(key, evidence, adapter.as_ref(), &policy)?
                .ok_or(IntakeError::RoundPending);
        }
        if self
            .guard
            .record_of(&key)
            .is_some_and(|r| !r.contradicted_claims.is_empty())
        {
            if let Ok(candidate) = adapter.verify(evidence, &policy) {
                self.guard.check_claim_allowed(
                    &key,
                    candidate.height,
                    candidate.evidence_version,
                    &candidate.claim_digest(),
                )?;
            }
        }
        let attestation = self.registry.submit(adapter.as_ref(), evidence, &policy)?;
        // The parent this evidence binds is what tells a later reader whether
        // the slot below it is still true (`DomainRegistration::slot_status`).
        if let Some(parent) = adapter.attested_parent(evidence) {
            if let Some(reg) = self.registry.domain_mut(&key) {
                reg.attested_parents
                    .insert((attestation.height, attestation.evidence_version), parent);
            }
        }
        Ok(attestation)
    }

    /// Cryptographically verify a contradicting finality proof against the same
    /// domain adapter at an already-accepted `(height, evidence_version)` and,
    /// when it certifies a distinct `state_root`, atomically withdraw the false
    /// attestation, slash its bonded carrier at the domain's routing ceiling,
    /// and transition the domain to [`crate::cross_domain::external::profile::DomainState::Faulted`].
    ///
    /// Security invariants:
    /// 1. The contradicting evidence MUST pass full cryptographic adapter
    ///    verification with `max_age = 0` (so historic equivocations remain
    ///    slashable after time advances) and `require_declared_match = true`.
    /// 2. The evidence format version MUST be the one the challenged slot was
    ///    accepted under. The window is not read again: a fork scheduled after
    ///    the acceptance does not shield the carrier.
    /// 3. Self-challenge (`challenger == carrier`) is unconditionally forbidden
    ///    so a dishonest prover cannot reclaim the challenger reward share.
    /// 4. State-root divergence is evaluated via [`subtle::ConstantTimeEq`].
    /// 5. For `PoW` domains, the contradicting proof must carry strictly more
    ///    accumulated difficulty bits than the accepted attestation. Equal
    ///    work is the external chain's own tie, which proves no carrier
    ///    false, so a sibling at the same height cannot slash.
    /// 6. The penalty is always computed at `economics.routing_ceiling_atoms`
    ///    so a colluding front-runner cannot dust-slash for 1 atom.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] leaving `self` unchanged if any check fails.
    ///
    /// Convenience: the door outside a block. A transaction takes the
    /// crate's own `slash_on_contradiction_at`, which carries the block time.
    pub fn slash_on_contradiction(
        &mut self,
        contradicting: &RawConsensusEvidence,
        challenger: Address,
        bls: Option<Box<dyn BlsVerifier>>,
    ) -> Result<ContradictionSlashOutcome, IntakeError> {
        self.slash_on_contradiction_at(contradicting, challenger, bls, 0)
    }

    /// [`Self::slash_on_contradiction`] inside a block whose time is
    /// `block_unix_secs`. Read against the time of registration, a chain that
    /// went on past it would look like it came from the future, and a false
    /// attestation could not be answered.
    pub(crate) fn slash_on_contradiction_at(
        &mut self,
        contradicting: &RawConsensusEvidence,
        challenger: Address,
        bls: Option<Box<dyn BlsVerifier>>,
        block_unix_secs: u64,
    ) -> Result<ContradictionSlashOutcome, IntakeError> {
        if contradicting.submitter != challenger {
            return Err(IntakeError::InvalidContradiction {
                reason: "contradiction evidence submitter must match challenger".to_string(),
            });
        }
        let key = DomainKey::from_parts(&contradicting.adapter, &contradicting.network);
        let Some(entry) = self.entries.get(&key) else {
            return Err(IntakeError::UnknownDomain);
        };
        if matches!(entry.spec, AdapterSpec::EthereumSync { .. }) && bls.is_none() {
            return Err(IntakeError::MissingBlsVerifier);
        }
        if matches!(entry.spec, AdapterSpec::EthereumSync { .. })
            && bls.as_ref().is_some_and(|v| v.sync_committee_closed())
        {
            return Err(IntakeError::CommitteeNotPinned);
        }
        let Some(reg) = self.registry.domain(&key) else {
            return Err(IntakeError::UnknownDomain);
        };
        let slot = (
            contradicting.declared_height,
            contradicting.evidence_version,
        );
        let Some(existing) = reg.attestations.get(&slot).cloned() else {
            return Err(IntakeError::InvalidContradiction {
                reason: format!(
                    "no accepted attestation at external height {} version {}",
                    slot.0, slot.1
                ),
            });
        };
        let Some(slashed_prover) = reg
            .attestation_provers
            .get(&existing.evidence_digest)
            .copied()
        else {
            return Err(IntakeError::MissingCarrier);
        };
        if slashed_prover == Address::zero() {
            return Err(IntakeError::MissingCarrier);
        }
        if slashed_prover == challenger {
            return Err(IntakeError::SelfChallengeForbidden);
        }
        // No version gate: the slot was accepted under this version, and a
        // fork scheduled since then must not put it beyond a challenge.
        let value_atoms = reg.economics.routing_ceiling_atoms;

        let adapter = entry.spec.build(bls, None);
        let mut challenge_policy = entry.policy.clone();
        challenge_policy.max_age = 0;
        challenge_policy.require_declared_match = true;
        let challenge_policy = clocked_policy(
            &challenge_policy,
            Some(reg),
            adapter.as_ref(),
            contradicting,
            block_unix_secs,
        );
        let verified = adapter
            .verify(contradicting, &challenge_policy)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;

        if verified.domain != existing.domain
            || verified.adapter != existing.adapter
            || verified.height != existing.height
            || verified.evidence_version != existing.evidence_version
        {
            return Err(IntakeError::InvalidContradiction {
                reason: "verified challenge attestation does not target the same domain slot"
                    .to_string(),
            });
        }
        if !adapter.contradicts(&existing, &verified) {
            return Err(IntakeError::InvalidContradiction {
                reason: "challenge attestation can be true together with the accepted one"
                    .to_string(),
            });
        }
        if let SecurityBacking::Work {
            difficulty_bits: accepted_bits,
        } = existing.security
        {
            if !out_works(accepted_bits, &verified.security) {
                return Err(IntakeError::InvalidContradiction {
                    reason: format!(
                        "PoW contradiction must carry more than {accepted_bits} difficulty bits"
                    ),
                });
            }
        }

        let registry_before = self.registry.clone();
        let (slashed_atoms, challenger_reward_atoms) =
            match self.registry.slash_verified_contradiction(
                &key,
                slashed_prover,
                existing.evidence_digest,
                value_atoms,
                challenger,
            ) {
                Ok(amounts) => amounts,
                Err(err) => {
                    self.registry = registry_before;
                    return Err(IntakeError::Registry(err));
                }
            };
        if let Err(err) = self.registry.mark_faulted(
            &key,
            &format!(
                "cryptographic contradiction proven at external height {} (version {})",
                existing.height, existing.evidence_version
            ),
        ) {
            self.registry = registry_before;
            return Err(IntakeError::Registry(err));
        }

        let local_height = self.registry.height();
        let _cooldown_until = self.guard.record_contradiction(
            key,
            existing.height,
            existing.evidence_version,
            existing.claim_digest(),
            local_height,
        );
        self.forget_withdrawn(&key, existing.height);

        Ok(ContradictionSlashOutcome {
            domain: key,
            slashed_prover,
            contradicted_digest: existing.evidence_digest,
            height: existing.height,
            evidence_version: existing.evidence_version,
            slashed_atoms,
            challenger_reward_atoms,
        })
    }

    /// Refute an accepted attestation with the successor that descends from a
    /// different parent.
    ///
    /// [`Self::slash_on_contradiction`] can only answer a challenge aimed at the
    /// slot the false claim occupies, so a claim whose slot the external chain
    /// has moved past - an abandoned branch - stays in the book and its carrier
    /// keeps the bond. This door takes the successor instead: evidence its own
    /// adapter accepts, one height above the challenged slot, whose verified
    /// parent digest disagrees with the block the challenged slot attested.
    ///
    /// Idempotency has two independent mechanisms. A first refutation withdraws
    /// the predecessor from the book, so a replay finds no accepted attestation
    /// at that slot; and every ruling is tombstoned in
    /// [`IntakeGuard::record_contradiction`] under the challenged claim digest.
    ///
    /// A proof-of-work predecessor is refused outright. Adjacency makes the
    /// witness exactly one block longer than the attested chain, so every
    /// honest one-block fork descends from "a different parent", and a
    /// difficulty comparison between the two windows measures that extra block
    /// and not a reorg. Work is refuted only by a witness that out-works the
    /// attested branch by a margin, which a one-successor challenge cannot
    /// carry.
    ///
    /// # Errors
    ///
    /// [`IntakeError::UnknownDomain`], [`IntakeError::MissingCarrier`],
    /// [`IntakeError::SelfChallengeForbidden`], [`IntakeError::CommitteeNotPinned`],
    /// [`IntakeError::MissingBlsVerifier`], a registry or adapter refusal, or
    /// [`IntakeError::InvalidContradiction`] naming the rule the witness failed.
    ///
    /// Convenience: the door outside a block. A transaction takes the
    /// crate's own `adjudicate_ancestry_at`, which carries the block time.
    pub fn adjudicate_ancestry(
        &mut self,
        successor: &RawConsensusEvidence,
        challenger: Address,
        bls: Option<Box<dyn BlsVerifier>>,
    ) -> Result<ContradictionSlashOutcome, IntakeError> {
        self.adjudicate_ancestry_at(successor, challenger, bls, 0)
    }

    /// [`Self::adjudicate_ancestry`] inside a block whose time is
    /// `block_unix_secs`.
    pub(crate) fn adjudicate_ancestry_at(
        &mut self,
        successor: &RawConsensusEvidence,
        challenger: Address,
        bls: Option<Box<dyn BlsVerifier>>,
        block_unix_secs: u64,
    ) -> Result<ContradictionSlashOutcome, IntakeError> {
        if successor.submitter != challenger {
            return Err(IntakeError::InvalidContradiction {
                reason: "ancestry witness submitter must match challenger".to_string(),
            });
        }
        let key = DomainKey::from_parts(&successor.adapter, &successor.network);
        let Some((spec, policy)) = self
            .entries
            .get(&key)
            .map(|entry| (entry.spec.clone(), entry.policy.clone()))
        else {
            return Err(IntakeError::UnknownDomain);
        };
        if matches!(spec, AdapterSpec::EthereumSync { .. }) && bls.is_none() {
            return Err(IntakeError::MissingBlsVerifier);
        }
        if matches!(spec, AdapterSpec::EthereumSync { .. })
            && bls.as_ref().is_some_and(|v| v.sync_committee_closed())
        {
            return Err(IntakeError::CommitteeNotPinned);
        }
        let Some(reg) = self.registry.domain(&key) else {
            return Err(IntakeError::UnknownDomain);
        };
        let value_atoms = reg.economics.routing_ceiling_atoms;

        let adapter = spec.build(bls, None);
        let mut challenge_policy = policy;
        challenge_policy.max_age = 0;
        challenge_policy.require_declared_match = true;
        let challenge_policy = clocked_policy(
            &challenge_policy,
            Some(reg),
            adapter.as_ref(),
            successor,
            block_unix_secs,
        );
        let verified = adapter
            .verify(successor, &challenge_policy)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        if verified.height == 0 {
            return Err(IntakeError::InvalidContradiction {
                reason: "an ancestry witness needs a predecessor height".to_string(),
            });
        }
        let parent = adapter.attested_parent(successor);

        let predecessor_slot = (verified.height - 1, verified.evidence_version);
        let Some(predecessor) = reg.attestations.get(&predecessor_slot).cloned() else {
            return Err(IntakeError::InvalidContradiction {
                reason: format!(
                    "no accepted attestation at predecessor height {} version {}",
                    predecessor_slot.0, predecessor_slot.1
                ),
            });
        };
        if matches!(predecessor.security, SecurityBacking::Work { .. }) {
            return Err(IntakeError::InvalidContradiction {
                reason: "a proof-of-work attestation cannot be refuted by its adjacent \
                         successor: the successor is one block longer by construction, so \
                         only a witness that out-works the attested branch by a margin \
                         could decide"
                    .to_string(),
            });
        }
        let Some(slashed_prover) = reg
            .attestation_provers
            .get(&predecessor.evidence_digest)
            .copied()
        else {
            return Err(IntakeError::MissingCarrier);
        };
        if slashed_prover == Address::zero() {
            return Err(IntakeError::MissingCarrier);
        }
        // A version that has closed over the challenged slot itself closed
        // after the slot was accepted, and shields nobody.
        if reg
            .versions
            .gate(predecessor.evidence_version, predecessor.height)
            .is_ok()
        {
            reg.versions
                .gate(verified.evidence_version, verified.height)
                .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        }

        let book_slot = crate::cross_domain::external::falsity::BookSlot {
            domain: predecessor.domain,
            adapter: predecessor.adapter,
            height: predecessor.height,
            evidence_version: predecessor.evidence_version,
            evidence_digest: predecessor.evidence_digest,
            carrier: slashed_prover,
            attested_block_hash: predecessor.attested_block_hash,
        };
        let witness = crate::cross_domain::external::falsity::SuccessorView {
            domain: verified.domain,
            adapter: verified.adapter,
            height: verified.height,
            evidence_version: verified.evidence_version,
            evidence_digest: verified.evidence_digest,
            carrier: successor.submitter,
            attested_parent: parent,
        };
        let ruling = crate::cross_domain::external::falsity::adjudicate(
            &witness,
            &book_slot,
            challenger,
            &std::collections::BTreeSet::new(),
        );
        if let crate::cross_domain::external::falsity::Ruling::Refused(refusal) = ruling {
            return Err(IntakeError::InvalidContradiction {
                reason: refusal.reason().to_string(),
            });
        }

        let registry_before = self.registry.clone();
        let (slashed_atoms, challenger_reward_atoms) =
            match self.registry.slash_verified_contradiction(
                &key,
                slashed_prover,
                predecessor.evidence_digest,
                value_atoms,
                challenger,
            ) {
                Ok(amounts) => amounts,
                Err(err) => {
                    self.registry = registry_before;
                    return Err(IntakeError::Registry(err));
                }
            };
        if let Err(err) = self.registry.mark_faulted(
            &key,
            &format!(
                "ancestry refutation at external height {} (successor {})",
                predecessor.height, verified.height
            ),
        ) {
            self.registry = registry_before;
            return Err(IntakeError::Registry(err));
        }
        let local_height = self.registry.height();
        let _cooldown_until = self.guard.record_contradiction(
            key,
            predecessor.height,
            predecessor.evidence_version,
            predecessor.claim_digest(),
            local_height,
        );
        self.forget_withdrawn(&key, predecessor.height);

        Ok(ContradictionSlashOutcome {
            domain: key,
            slashed_prover,
            contradicted_digest: predecessor.evidence_digest,
            height: predecessor.height,
            evidence_version: predecessor.evidence_version,
            slashed_atoms,
            challenger_reward_atoms,
        })
    }

    /// The round path of [`Self::submit_evidence`]. Verifies without
    /// committing, folds the verdict into the round, and acts on what the
    /// round became:
    ///
    /// - `AgreedClaim` -> the winning attestation is committed to the book
    ///   under the first carrier of the winning claim, and returned;
    /// - `AgreedRefusal` -> the round closed negatively; nothing commits;
    /// - `Disputed` -> the domain is marked faulted with the round named in
    ///   the reason, and stays so until the challenge game resolves it;
    /// - `Open` -> the answer was recorded; nothing more to do yet.
    fn submit_to_round(
        &mut self,
        key: DomainKey,
        evidence: &RawConsensusEvidence,
        adapter: &dyn ExternalFinalityAdapter,
        policy: &VerificationPolicy,
    ) -> Result<Option<FinalityAttestation>, IntakeError> {
        let verdict = self.registry.evaluate(adapter, evidence, policy);
        // Boundary refusals that are not answers about the claim must not
        // enter the round at all: an unknown domain or an unbonded prover is
        // the caller's problem, not a vote. The quorum fold handles adapter
        // errors; registry-level refusals surface here.
        if let Err(err) = &verdict {
            if !matches!(err, RegistryError::Adapter(_)) {
                return Err(IntakeError::Registry(err.clone()));
            }
        }
        let verdict_for_round = match &verdict {
            Ok(att) => Ok(att.clone()),
            Err(RegistryError::Adapter(adapter_err)) => Err(adapter_err.clone()),
            // Unreachable by the early return above; refusing loudly beats
            // a quiet wrong vote.
            Err(other) => return Err(IntakeError::Registry(other.clone())),
        };
        let local_height = self.registry.height();
        // The round is already AgreedClaim
        // or Disputed when a later step fails, and the error path used to
        // persist that half-applied state - a round that says agreed with
        // nothing committed, refusing every later vote. The quorum fold is
        // transactional: if the consequence (commit, fault) fails, the round
        // goes back to what it was before the vote was folded.
        let quorum_before = self.quorum.clone();
        let fold = self
            .quorum
            .submit(key, evidence, &verdict_for_round, local_height);
        let state = match fold {
            Ok(state) => state,
            Err(err) => {
                self.quorum = quorum_before;
                return Err(err.into());
            }
        };
        let outcome = match state {
            RoundState::AgreedClaim { attestation, .. } => {
                let winner = *attestation;
                let slot = (winner.height, winner.evidence_version);
                let winner_claim = winner.claim_digest();
                if let Err(err) = self.guard.check_claim_allowed(
                    &key,
                    winner.height,
                    winner.evidence_version,
                    &winner_claim,
                ) {
                    self.quorum = quorum_before;
                    return Err(IntakeError::Guard(err));
                }
                // The carrier is the first prover whose full claim digest
                // matches the winner. A missing one breaks a round invariant,
                // so it is refused instead of crediting whoever closed the round.
                let Some(carrier) = self
                    .quorum
                    .round_of(&key, evidence.declared_height)
                    .and_then(|round| first_carrier(round, &winner_claim))
                else {
                    self.quorum = quorum_before;
                    return Err(IntakeError::MissingCarrier);
                };
                match self.registry.commit_attestation(&winner, carrier) {
                    Ok(()) => {
                        // The vote that closed the round carries the winning
                        // claim, so its parent is the winner's.
                        let carries_winner = verdict
                            .as_ref()
                            .is_ok_and(|att| att.claim_digest() == winner_claim);
                        let parent = carries_winner
                            .then(|| adapter.attested_parent(evidence))
                            .flatten();
                        if let (Some(parent), Some(reg)) = (parent, self.registry.domain_mut(&key))
                        {
                            reg.attested_parents.insert(slot, parent);
                        }
                        Ok(Some(winner))
                    }
                    Err(err) => {
                        self.quorum = quorum_before;
                        Err(IntakeError::Registry(err))
                    }
                }
            }
            RoundState::Disputed => {
                // The fault reason names the groups by their stable keys, so
                // the history entry reads as evidence, not as a shrug.
                let standings = self
                    .quorum
                    .round_of(&key, evidence.declared_height)
                    .map(|round| {
                        round
                            .entries
                            .iter()
                            .map(|e| e.answer.group_key())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let guard_before = self.guard.clone();
                let _tripped = self.guard.record_adverse_round(key, local_height);
                match self.registry.mark_faulted(
                    &key,
                    &format!(
                        "quorum round at external height {} froze in dispute; answers: [{standings}]",
                        evidence.declared_height
                    ),
                ) {
                    Ok(()) => Ok(None),
                    Err(err) => {
                        self.quorum = quorum_before;
                        self.guard = guard_before;
                        Err(IntakeError::Registry(err))
                    }
                }
            }
            // A refused round says what its provers carried, not what the
            // domain is: counting it against the domain would let the provers
            // freeze it with their own bad bytes, bond untouched.
            RoundState::AgreedRefusal { .. } | RoundState::Open => Ok(None),
        };
        outcome
    }

    /// Bonds an additional prover to a registered domain. Registration
    /// bonds the poster; a quorum needs several bonded provers, and this is
    /// their door. Thin delegation, kept on the intake so `Blockchain`
    /// talks to one surface.
    ///
    /// # Errors
    ///
    /// The registry's refusals: unknown domain, insufficient bond, or a
    /// prover that is already bonded here.
    pub fn bond_prover(
        &mut self,
        key: &DomainKey,
        prover: Address,
        bond_atoms: u128,
    ) -> Result<(), IntakeError> {
        self.registry
            .bond_prover(key, prover, bond_atoms)
            .map_err(IntakeError::Registry)
    }

    /// Installs a quorum policy for one domain, turning its submissions into
    /// multi-prover rounds. Consensus action: reached through the chain
    /// actor, never set locally, for the same reason registration is.
    ///
    /// # Errors
    ///
    /// [`IntakeError::UnknownDomain`] for a domain that was never
    /// registered: a policy for nothing would be a silent no-op that reads
    /// as protection.
    pub fn set_quorum_policy(
        &mut self,
        key: &DomainKey,
        policy: QuorumPolicy,
    ) -> Result<(), IntakeError> {
        if !self.entries.contains_key(key) {
            return Err(IntakeError::UnknownDomain);
        }
        // The intake commits winning claims to the attestation book, and the
        // quorum module's own docs name the rule: `AcceptMostCommon` is
        // "never for a state root that will be committed to".
        // That refusal is enforced by `QuorumRounds::set_policy`
        // itself - the pub setter used to bypass it - and the intake maps it
        // to its own named error. The shape rules below are this surface's
        // own: it is the surface that commits.
        if policy.agreement_threshold == 0 {
            return Err(IntakeError::InvalidQuorumPolicy {
                reason: "the agreement threshold is zero",
            });
        }
        if policy.agreement_threshold > policy.max_participants {
            return Err(IntakeError::InvalidQuorumPolicy {
                reason: "the threshold is above the number of seats",
            });
        }
        if policy.max_participants > MAX_QUORUM_PARTICIPANTS {
            return Err(IntakeError::InvalidQuorumPolicy {
                reason: "too many seats",
            });
        }
        // A threshold at or below half of the seats lets two rival groups
        // both reach it, so the first group to fill wins a race.
        if policy.agreement_threshold <= policy.max_participants / 2 {
            return Err(IntakeError::InvalidQuorumPolicy {
                reason: "the threshold is not a strict majority of the seats",
            });
        }
        // The intake commits winning claims to the attestation book, and the
        // quorum module's own docs name the rule: `AcceptMostCommon` is
        // "never for a state root that will be committed to". A policy that
        // shrugs at disputes is not protection, it is the appearance of it.
        // `QuorumRounds::set_policy` is `pub(super)`, so
        // this refusal cannot be bypassed from outside the module. It is
        // categorical - refused whatever the bonded seats are - so it is
        // named before the state-dependent feasibility check below, which
        // would otherwise shadow it behind "fewer provers are bonded".
        if matches!(policy.dispute, DisputeBehavior::AcceptMostCommon)
            || matches!(
                policy.low_participants,
                LowParticipantsBehavior::AcceptMostCommon
            )
        {
            return Err(IntakeError::PermissiveQuorumPolicy);
        }
        let bonded = self.registry.domain(key).map_or(0, |reg| reg.provers.len());
        if policy.agreement_threshold > bonded {
            return Err(IntakeError::InvalidQuorumPolicy {
                reason: "fewer provers are bonded than the threshold needs",
            });
        }
        // Attestations accepted before this policy existed stay in the book.
        // They carry no quorum mark, so they do not satisfy the commitment
        // gate until a round confirms them; and taking them out would let a
        // registrant who carried a false one put it beyond every challenge by
        // changing the rules.
        if self.quorum.policy_of(key) != Some(&policy) {
            self.quorum.restart_votes(key);
        }
        self.quorum.set_policy(*key, policy);
        Ok(())
    }

    /// The retained round for one domain and external height, with the key
    /// type the round book uses. Read path for `Blockchain`.
    #[must_use]
    pub fn quorum_round(
        &self,
        round_key: &RoundKey,
    ) -> Option<&crate::cross_domain::external::intake_quorum::QuorumRound> {
        self.quorum.rounds.get(round_key)
    }

    /// Replaces one domain's version policy after a scheduled fork.
    ///
    /// # Errors
    ///
    /// The registry's refusals, stringified.
    fn apply_version_policy(
        &mut self,
        key: &DomainKey,
        versions: VersionPolicy,
    ) -> Result<(), String> {
        self.registry
            .set_version_policy(key, versions)
            .map_err(|e| e.to_string())
    }

    /// Queues an evidence-format fork for `FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS`
    /// Budlum blocks. The fork is checked now, against the version policy as
    /// it stands and against the spec's pinned fork schedule, but the version
    /// policy does not change until the window has passed unrefuted
    /// (`activate_matured_fork_schedules`). One fork per domain waits
    /// at a time.
    ///
    /// # Errors
    ///
    /// An unknown or non-serving domain, a fork already waiting, a fork the
    /// version policy refuses, or a fork height before the network's pinned
    /// activation height.
    pub fn propose_fork_schedule(
        &mut self,
        key: &DomainKey,
        proposer: Address,
        (old_version, new_version): (u32, u32),
        fork_height: u64,
        grace_heights: u64,
    ) -> Result<PendingForkSchedule, IntakeError> {
        let (entry, _) = self.serving_entry(key)?;
        if self.pending_fork_schedules.contains_key(key) {
            return Err(IntakeError::PendingForkAlreadyScheduled);
        }
        if let Some(pinned_height) = entry.spec.pinned_fork_height(new_version) {
            if fork_height < pinned_height {
                return Err(IntakeError::ForkViolatesPinnedSchedule {
                    version: new_version,
                    requested_height: fork_height,
                    pinned_height,
                });
            }
        }
        let Some(reg) = self.registry.domain(key) else {
            return Err(IntakeError::UnknownDomain);
        };
        // A dry run: the fork lands only on a version the adapter itself
        // accepts, and the same check runs again when the window closes.
        let mut dry_run = reg.versions.clone();
        dry_run.schedule_fork(
            old_version,
            new_version,
            fork_height,
            grace_heights,
            &reg.record.descriptor.accepted_evidence_versions,
        )?;
        let proposed_at_height = self.registry.height();
        let pending = PendingForkSchedule {
            proposer,
            old_version,
            new_version,
            fork_height,
            grace_heights,
            proposed_at_height,
            activates_at_height: proposed_at_height
                .saturating_add(FORK_SCHEDULE_CHALLENGE_WINDOW_BLOCKS),
        };
        self.pending_fork_schedules.insert(*key, pending.clone());
        Ok(pending)
    }

    /// Moves every pending fork whose challenge window has passed into its
    /// domain's version policy. Driven by [`Self::on_block_committed`], so
    /// every node promotes the same forks at the same height. A fork whose
    /// domain stopped serving in the meantime, or that the version policy no
    /// longer takes, is dropped rather than applied.
    fn activate_matured_fork_schedules(&mut self) -> usize {
        let height = self.registry.height();
        let matured: Vec<DomainKey> = self
            .pending_fork_schedules
            .iter()
            .filter(|(_, pending)| height >= pending.activates_at_height)
            .map(|(key, _)| *key)
            .collect();
        let mut activated = 0usize;
        for key in matured {
            let Some(pending) = self.pending_fork_schedules.remove(&key) else {
                continue;
            };
            let Some(reg) = self.registry.domain(&key) else {
                continue;
            };
            if !reg.record.state.serves() {
                continue;
            }
            let mut versions = reg.versions.clone();
            if versions
                .schedule_fork(
                    pending.old_version,
                    pending.new_version,
                    pending.fork_height,
                    pending.grace_heights,
                    &reg.record.descriptor.accepted_evidence_versions,
                )
                .is_ok()
                && self.apply_version_policy(&key, versions).is_ok()
            {
                activated = activated.saturating_add(1);
            }
        }
        activated
    }

    /// Refutes a pending fork inside its challenge window. The challenger
    /// shows finality evidence of the outgoing version strictly past the
    /// claimed sunset height, verified by the domain's own adapter. The fork
    /// is cancelled, the proposer's bond is slashed, and the domain keeps
    /// serving under the version policy it had.
    ///
    /// # Errors
    ///
    /// No pending fork, a closed window, a challenge by the proposer, evidence
    /// of another domain or version, evidence at or below the sunset height,
    /// or evidence the adapter refuses. A refusal leaves `self` unchanged.
    ///
    /// Convenience: the door outside a block. A transaction takes the
    /// crate's own `challenge_scheduled_fork_at`, which carries the block time.
    pub fn challenge_scheduled_fork(
        &mut self,
        challenge: &ScheduledForkChallenge,
        bls: Option<Box<dyn BlsVerifier>>,
    ) -> Result<ContradictionSlashOutcome, IntakeError> {
        self.challenge_scheduled_fork_at(challenge, bls, 0)
    }

    /// [`Self::challenge_scheduled_fork`] inside a block whose time is
    /// `block_unix_secs`.
    pub(crate) fn challenge_scheduled_fork_at(
        &mut self,
        challenge: &ScheduledForkChallenge,
        bls: Option<Box<dyn BlsVerifier>>,
        block_unix_secs: u64,
    ) -> Result<ContradictionSlashOutcome, IntakeError> {
        let evidence = &challenge.refuting_evidence;
        if evidence.submitter != challenge.challenger {
            return Err(IntakeError::InvalidContradiction {
                reason: "refuting evidence submitter must match challenger".to_string(),
            });
        }
        let Some(pending) = self.pending_fork_schedules.get(&challenge.domain).cloned() else {
            return Err(IntakeError::NoPendingForkSchedule);
        };
        if challenge.challenger == pending.proposer || challenge.challenger == Address::zero() {
            return Err(IntakeError::SelfChallengeForbidden);
        }
        let local_height = self.registry.height();
        if local_height >= pending.activates_at_height {
            return Err(IntakeError::ForkChallengeWindowClosed {
                closed_at: pending.activates_at_height,
            });
        }
        let Some(entry) = self.entries.get(&challenge.domain) else {
            return Err(IntakeError::UnknownDomain);
        };
        if matches!(entry.spec, AdapterSpec::EthereumSync { .. }) && bls.is_none() {
            return Err(IntakeError::MissingBlsVerifier);
        }
        if DomainKey::from_parts(&evidence.adapter, &evidence.network) != challenge.domain {
            return Err(IntakeError::InvalidContradiction {
                reason: "refuting evidence names another domain".to_string(),
            });
        }
        if evidence.evidence_version != pending.old_version {
            return Err(IntakeError::InvalidContradiction {
                reason: format!(
                    "refuting evidence carries version {}, the outgoing version is {}",
                    evidence.evidence_version, pending.old_version
                ),
            });
        }
        let Some(sunset_height) = pending.fork_height.checked_add(pending.grace_heights) else {
            return Err(IntakeError::InvalidContradiction {
                reason: "the pending fork's sunset height overflows".to_string(),
            });
        };
        if evidence.declared_height <= sunset_height {
            return Err(IntakeError::InvalidContradiction {
                reason: format!(
                    "refuting evidence height {} does not exceed the claimed sunset height {sunset_height}",
                    evidence.declared_height
                ),
            });
        }
        let Some(reg) = self.registry.domain(&challenge.domain) else {
            return Err(IntakeError::UnknownDomain);
        };
        reg.versions
            .gate(evidence.evidence_version, evidence.declared_height)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let adapter = entry.spec.build(bls, None);
        let mut challenge_policy = entry.policy.clone();
        challenge_policy.max_age = 0;
        challenge_policy.require_declared_match = true;
        let challenge_policy = clocked_policy(
            &challenge_policy,
            Some(reg),
            adapter.as_ref(),
            evidence,
            block_unix_secs,
        );
        let verified = adapter
            .verify(evidence, &challenge_policy)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let evidence_bytes =
            bincode::serialize(evidence).map_err(|e| IntakeError::InvalidContradiction {
                reason: e.to_string(),
            })?;
        let digest = hash_fields_bytes(&[
            b"BDLM_FORK_SCHEDULE_CHALLENGE_V1",
            challenge.domain.as_bytes(),
            &pending.old_version.to_le_bytes(),
            &pending.new_version.to_le_bytes(),
            &pending.fork_height.to_le_bytes(),
            &pending.grace_heights.to_le_bytes(),
            &evidence_bytes,
        ]);
        let (slashed_atoms, challenger_reward_atoms) = self.registry.slash_fork_proposer(
            &challenge.domain,
            pending.proposer,
            digest,
            challenge.challenger,
        )?;
        self.pending_fork_schedules.remove(&challenge.domain);
        self.guard
            .record_adverse_round(challenge.domain, local_height);
        Ok(ContradictionSlashOutcome {
            domain: challenge.domain,
            slashed_prover: pending.proposer,
            contradicted_digest: digest,
            height: verified.height,
            evidence_version: evidence.evidence_version,
            slashed_atoms,
            challenger_reward_atoms,
        })
    }

    /// The descriptor a registered domain was admitted under, for the RPC
    /// surface. Reads the stored entry rather than rebuilding the adapter:
    /// display must not require crypto to be installed.
    #[must_use]
    pub fn descriptor_of(&self, key: &DomainKey) -> Option<AdapterDescriptor> {
        self.registry
            .domain(key)
            .map(|reg| reg.record.descriptor.clone())
    }

    /// A deterministic digest over the whole intake state. This is the
    /// commitment consumers compare until a header root is earned (see the
    /// module docs for why the header is not extended yet). Bincode over a
    /// `BTreeMap`-backed structure is order-stable, so two nodes that applied
    /// the same events fold the same bytes.
    ///
    /// # Errors
    ///
    /// Returns the serializer's message when the state cannot be encoded;
    /// callers surface it rather than substituting a default digest, because
    /// a digest that silently becomes constant is worse than an error.
    pub fn state_digest(&self) -> Result<[u8; 32], String> {
        let bytes = bincode::serialize(self).map_err(|e| e.to_string())?;
        Ok(hash_fields_bytes(&[b"BDLM_EXTERNAL_INTAKE_V1", &bytes]))
    }

    /// The ordered keyed Merkle root the global header carries: one leaf per
    /// registered domain, keyed `domain/<key>`, over its intake entry and its
    /// registry record, and one leaf `state` over the whole intake digest, so
    /// a light client opens one domain with a logarithmic path while the root
    /// still binds every byte of the intake.
    ///
    /// # Errors
    ///
    /// The serializer's message when the state cannot be encoded.
    pub fn keyed_root(&self) -> Result<[u8; 32], String> {
        let mut tree = crate::core::module_tree::KeyedMerkle::new(
            crate::core::module_tree::EXTERNAL_INTAKE_TREE_DOMAIN,
        );
        for (key, entry) in &self.entries {
            let entry_bytes = bincode::serialize(entry).map_err(|e| e.to_string())?;
            let record_bytes = bincode::serialize(&self.registry.domain(key).map(|r| &r.record))
                .map_err(|e| e.to_string())?;
            let mut leaf_key = b"domain/".to_vec();
            leaf_key.extend_from_slice(&key.0);
            tree.insert(
                leaf_key,
                hash_fields_bytes(&[
                    b"BDLM_EXTERNAL_INTAKE_DOMAIN_V1",
                    &entry_bytes,
                    &record_bytes,
                ]),
            );
        }
        tree.insert(b"state".to_vec(), self.state_digest()?);
        Ok(tree.root())
    }

    /// Constructs the node's production BLS verifier. One function, so the
    /// call sites (chain actor, RPC) cannot end up with two different pairing
    /// configurations for the same chain.
    #[must_use]
    pub fn production_bls() -> Box<dyn BlsVerifier> {
        Box::new(PairingBls)
    }

    /// Whether a round of `domain` that `prover` answered is still open: its
    /// answer may yet be the claim the round agrees on, and the bond behind it
    /// has to be there when it is. A leaving prover answers nothing new and an
    /// open round is swept, so this ends by itself.
    #[must_use]
    pub(crate) fn awaits_decision(&self, domain: &DomainKey, prover: &Address) -> bool {
        self.quorum.rounds_of(domain).iter().any(|round| {
            round.state == RoundState::Open && round.entries.iter().any(|e| e.prover == *prover)
        })
    }

    /// Default economics for a newly proposed domain: a conservative ceiling
    /// with fee and challenge terms under which honesty is provably cheaper.
    /// Callers may pass their own; this exists so a registrant has one
    /// documented starting point instead of five magic numbers.
    /// Convenience: the starting economics a registrant's client builds an `ExternalDomainTx::Register` from; the RPC that used it is a transaction now.
    #[must_use]
    pub const fn conservative_economics(routing_ceiling_atoms: u128) -> DomainEconomics {
        DomainEconomics {
            routing_ceiling_atoms,
            fee: ProverFee {
                base_atoms: 1,
                value_bps: 10,
            },
            challenge: ChallengeReward {
                bps_of_slash: 500,
                floor_atoms: 1,
            },
            unbonding_heights: 1000,
        }
    }

    /// The registration of `key` when it serves, or the refusal.
    fn serving_registration(
        &self,
        key: &DomainKey,
    ) -> Result<
        (
            &IntakeEntry,
            &crate::cross_domain::external::registry::DomainRegistration,
        ),
        IntakeError,
    > {
        let (Some(entry), Some(reg)) = (self.entries.get(key), self.registry.domain(key)) else {
            return Err(IntakeError::UnknownDomain);
        };
        if !reg.record.state.serves() {
            return Err(IntakeError::Registry(RegistryError::NotServing {
                state: format!("{:?}", reg.record.state),
            }));
        }
        Ok((entry, reg))
    }

    /// The attestation of `key` at `height` that another domain may stand on:
    /// the newest format's, live, and decided by a quorum where the domain
    /// asks for one.
    fn attestation_to_build_on<'a>(
        &self,
        key: &DomainKey,
        reg: &'a crate::cross_domain::external::registry::DomainRegistration,
        height: u64,
    ) -> Option<&'a FinalityAttestation> {
        let needs_quorum = self.quorum.policy_of(key).is_some();
        reg.attestations
            .range((height, 0)..=(height, u32::MAX))
            .rev()
            .map(|(_, att)| att)
            .find(|att| {
                reg.slot_status(att.height, att.evidence_version).is_live()
                    && (!needs_quorum
                        || reg.is_quorum_decided(att.height, att.evidence_version, &att.state_root))
            })
    }

    /// What `key` attested at `height` was withdrawn as false: the round that
    /// agreed on it is forgotten, and so is every rollup row built on it.
    pub(super) fn forget_withdrawn(&mut self, key: &DomainKey, height: u64) {
        self.quorum.reopen(key, height);
        for rollup in self.rollup_domains.values_mut() {
            rollup.drop_rows_resting_on(key, height);
        }
    }

    /// Register a rollup settling on a serving Ethereum parent domain.
    ///
    /// The parent must be an `EthereumSync` domain with a pinned committee:
    /// it is the one family here that attests an execution state root, the
    /// root a settlement contract lives under. An optimistic rollup also
    /// needs the parent's clock, so its network must be a known Ethereum
    /// network. An external DA binding must name a serving, pinned
    /// data-availability domain that samples at least as much as the rollup
    /// asks for.
    ///
    /// WIRING: production door of `rollup_l1` (wired via
    /// `ExternalDomainTx::RegisterRollup`).
    ///
    /// # Errors
    ///
    /// [`IntakeError`] naming the refused spec, bond, economics, parent or DA
    /// binding.
    pub fn register_rollup_domain(
        &mut self,
        request: crate::cross_domain::external::rollup_l1::RollupRegistrationRequest,
    ) -> Result<DomainKey, IntakeError> {
        use crate::cross_domain::external::rollup_l1::{
            RollupDaBinding, RollupDomainEntry, RollupProofModel, RollupVerifyError,
        };

        request.spec.validate()?;
        let need = request.economics.required_bond_atoms().max(1);
        if request.bond_atoms < need {
            return Err(IntakeError::Registry(RegistryError::InsufficientBond {
                posted: request.bond_atoms,
                required: need,
            }));
        }
        if !honesty_is_cheaper_across_the_range(&request.economics) {
            return Err(IntakeError::DishonestEconomics);
        }
        let (parent_entry, _) = self.serving_registration(&request.spec.parent_domain)?;
        let AdapterSpec::EthereumSync {
            network: parent_network,
            committee: Some(_),
        } = &parent_entry.spec
        else {
            return Err(RollupVerifyError::ParentL1MissingStateRootAttestation.into());
        };
        if matches!(
            request.spec.proof_model,
            RollupProofModel::OptimisticFaultProof { .. }
        ) && crate::cross_domain::external::rollup_l1::ethereum_genesis_time(parent_network)
            .is_none()
        {
            return Err(RollupVerifyError::ParentClockUnknown.into());
        }
        if let RollupDaBinding::ExternalDaDomain {
            da_domain,
            min_samples,
            ..
        } = &request.spec.da_binding
        {
            let (da_entry, _) = self.serving_registration(da_domain)?;
            if !matches!(
                &da_entry.spec,
                AdapterSpec::DataAvailability { committee: Some(c), .. } if c.min_samples >= *min_samples
            ) {
                return Err(RollupVerifyError::InvalidDaBinding.into());
            }
        }
        let key = request.spec.domain_key();
        if self.rollup_domains.contains_key(&key) || self.entries.contains_key(&key) {
            return Err(IntakeError::DuplicateRollupDomain(key));
        }
        self.rollup_domains.insert(
            key,
            RollupDomainEntry {
                spec: request.spec,
                economics: request.economics,
                bond_atoms: request.bond_atoms,
                poster: request.poster,
                latest_established_l2_height: None,
                rows_by_l2_height: std::collections::BTreeMap::new(),
            },
        );
        Ok(key)
    }

    /// Verify one rollup batch against the parent's accepted attestation at
    /// `proof.l1_height` and record the row.
    ///
    /// WIRING: production door of `rollup_l1::verify_rollup_state_proof`
    /// (wired via `ExternalDomainTx::SubmitRollupStateProof`).
    ///
    /// # Errors
    ///
    /// [`IntakeError`] when the rollup or its parent is unknown or not
    /// serving, the parent holds no attestation at that height, a proof
    /// fails, or the row would regress or contradict an established root.
    pub fn submit_rollup_state_proof(
        &mut self,
        proof: &crate::cross_domain::external::rollup_l1::RollupStateProofSubmission,
    ) -> Result<crate::cross_domain::external::rollup_l1::CertifiedRollupRow, IntakeError> {
        use crate::consensus::universal_finality::FinalityGuarantee;
        use crate::cross_domain::external::rollup_l1::{
            ExternalDaSnapshot, ParentL1Snapshot, RollupDaBinding,
        };

        let Some(rollup) = self.rollup_domains.get(&proof.rollup_domain) else {
            return Err(IntakeError::UnknownDomain);
        };
        let parent_key = rollup.spec.parent_domain;
        let (parent_entry, parent_reg) = self.serving_registration(&parent_key)?;
        let Some(l1_att) = self.attestation_to_build_on(&parent_key, parent_reg, proof.l1_height)
        else {
            return Err(IntakeError::UnattestedParentL1Height {
                parent_domain: parent_key,
                l1_height: proof.l1_height,
            });
        };
        let l1_unix_time = match &parent_entry.spec {
            AdapterSpec::EthereumSync { network, .. } => {
                crate::cross_domain::external::rollup_l1::ethereum_slot_time(network, l1_att.height)
            }
            _ => None,
        };
        let parent = ParentL1Snapshot {
            parent_domain: parent_key,
            l1_height: proof.l1_height,
            l1_state_root: l1_att.state_root,
            l1_unix_time,
            parent_finality: FinalityGuarantee::for_external_spec_with_backing(
                &parent_entry.spec,
                Some(&l1_att.security),
            ),
            parent_live_ceiling_atoms: parent_reg.economics.routing_ceiling_atoms,
        };
        let external_da = match &rollup.spec.da_binding {
            RollupDaBinding::ParentL1 => Ok(None),
            RollupDaBinding::ExternalDaDomain { da_domain, .. } => match proof.da_height {
                None => Ok(None),
                Some(da_height) => match self.serving_registration(da_domain) {
                    Err(err) => Err(err.to_string()),
                    Ok((da_entry, da_reg)) => {
                        let att = self.attestation_to_build_on(da_domain, da_reg, da_height);
                        match (&da_entry.spec, att) {
                            (
                                AdapterSpec::DataAvailability {
                                    committee: Some(committee),
                                    ..
                                },
                                Some(att),
                            ) => Ok(Some(ExternalDaSnapshot {
                                da_domain: *da_domain,
                                da_height,
                                data_root: att.state_root,
                                attested_min_samples: committee.min_samples,
                                da_guarantee: FinalityGuarantee::for_external_spec_with_backing(
                                    &da_entry.spec,
                                    Some(&att.security),
                                ),
                            })),
                            (_, None) => Err(format!("no DA attestation at height {da_height}")),
                            _ => Err("the bound DA domain is not a pinned DA adapter".into()),
                        }
                    }
                },
            },
        };
        let row = crate::cross_domain::external::rollup_l1::verify_rollup_state_proof(
            &rollup.spec,
            rollup.economics.routing_ceiling_atoms,
            &parent,
            proof,
            external_da,
        )?;
        if let Some(entry) = self.rollup_domains.get_mut(&proof.rollup_domain) {
            entry.record_verified_row(row.clone())?;
        }
        Ok(row)
    }

    /// Remove a rollup domain and hand back its deposit.
    ///
    /// WIRING: wired via `ExternalDomainTx::RetireRollup`.
    ///
    /// # Errors
    ///
    /// [`IntakeError::UnknownDomain`] or [`IntakeError::NotTheRollupPoster`].
    pub fn retire_rollup_domain(
        &mut self,
        key: &DomainKey,
        sender: &Address,
    ) -> Result<u128, IntakeError> {
        let Some(entry) = self.rollup_domains.get(key) else {
            return Err(IntakeError::UnknownDomain);
        };
        if entry.poster != *sender {
            return Err(IntakeError::NotTheRollupPoster);
        }
        Ok(self
            .rollup_domains
            .remove(key)
            .map_or(0, |entry| entry.bond_atoms))
    }

    /// The row at the highest proven L2 height of `rollup_domain`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn certified_rollup_row(
        &self,
        rollup_domain: &DomainKey,
    ) -> Option<&crate::cross_domain::external::rollup_l1::CertifiedRollupRow> {
        self.rollup_domains.get(rollup_domain)?.latest_row()
    }

    fn serving_entry(&self, key: &DomainKey) -> Result<(&IntakeEntry, &str), IntakeError> {
        let Some(entry) = self.entries.get(key) else {
            return Err(IntakeError::UnknownDomain);
        };
        let Some(reg) = self.registry.domain(key) else {
            return Err(IntakeError::UnknownDomain);
        };
        if !reg.record.state.serves() {
            return Err(IntakeError::Registry(RegistryError::NotServing {
                state: format!("{:?}", reg.record.state),
            }));
        }
        Ok((entry, reg.record.descriptor.name.as_str()))
    }

    /// Freezes `key` on an objectively proven `fault`, once per fault.
    ///
    /// `fault` names the offence itself: who, and at which position of the
    /// external chain. Nothing the submitter can vary around the same offence
    /// belongs in it; that goes to `detail`. A proof stays valid forever, so
    /// without this memory anyone could freeze a readmitted domain again with
    /// the proof its readmission had already answered. The memory is the
    /// domain's own state history.
    fn freeze_on_fault(
        &mut self,
        key: &DomainKey,
        fault: &str,
        detail: &str,
    ) -> Result<(), IntakeError> {
        let Some(reg) = self.registry.domain(key) else {
            return Err(IntakeError::UnknownDomain);
        };
        let judged = reg.record.history.iter().any(|event| {
            event.to == crate::cross_domain::external::DomainState::Faulted
                && event
                    .reason
                    .strip_prefix(fault)
                    .is_some_and(|rest| rest.starts_with(" ("))
        });
        if judged {
            return Err(IntakeError::FaultAlreadyJudged {
                fault: fault.to_string(),
            });
        }
        let local_height = self.registry.height();
        let _ = self.guard.record_adverse_round(*key, local_height);
        self.registry
            .mark_faulted(key, &format!("{fault} ({detail})"))
            .map_err(IntakeError::Registry)
    }

    /// Verify objective `HotStuff` same-view double-vote equivocation against
    /// the domain's pinned committee and freeze the domain.
    ///
    /// WIRING: objective `HotStuff` equivocation door freezing `AdapterSpec::HotStuffQc` domains (wired via `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `HotStuffQc` domain, unpinned, or `proof` fails cryptographic
    /// equivocation verification.
    pub fn adjudicate_hotstuff_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::hotstuff::HotStuffEquivocationProof,
    ) -> Result<([u8; 32], u64), IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::HotStuffQc { network, committee } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::hotstuff::ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = committee else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (offender, weight) =
            crate::cross_domain::external::hotstuff::verify_hotstuff_equivocation(
                network, pinned, proof,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "HotStuff validator {} equivocated at epoch {} view {}",
                hex::encode(offender),
                proof.epoch,
                proof.view
            ),
            &format!("weight={weight}"),
        )?;
        Ok((offender, weight))
    }

    /// Verify objective `Casper-FFG` double-vote or surround-vote slashing
    /// evidence against the domain's pinned committee and freeze the domain.
    ///
    /// WIRING: objective `Casper-FFG` equivocation door freezing `AdapterSpec::CasperFfg` domains (wired via `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `CasperFfg` domain, unpinned, or `evidence` fails cryptographic
    /// slashing verification.
    pub fn adjudicate_casper_ffg_equivocation(
        &mut self,
        key: &DomainKey,
        evidence: &crate::cross_domain::external::casper_ffg::FfgEquivocationProof,
    ) -> Result<
        (
            crate::cross_domain::external::casper_ffg::FfgSlashingKind,
            u64,
        ),
        IntakeError,
    > {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::CasperFfg { network, committee } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::casper_ffg::CASPER_FFG_ADAPTER_NAME
                    .to_string(),
            }));
        };
        let Some(pinned) = committee else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (kind, weight) =
            crate::cross_domain::external::casper_ffg::verify_ffg_slashing_evidence(
                network, pinned, evidence,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "Casper-FFG validator {} equivocated at target epoch {}",
                hex::encode(evidence.vote_a.signer),
                evidence
                    .vote_a
                    .target_epoch
                    .max(evidence.vote_b.target_epoch)
            ),
            &format!("{kind:?}, stake={weight}"),
        )?;
        Ok((kind, weight))
    }

    /// Verify objective `Mysticeti` same-round `DAG` equivocation against the
    /// domain's pinned committee and freeze the domain.
    ///
    /// WIRING: objective `Mysticeti` equivocation door freezing `AdapterSpec::MysticetiDag` domains (wired via `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `MysticetiDag` domain, unpinned, or `proof` fails cryptographic
    /// equivocation verification.
    pub fn adjudicate_mysticeti_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::mysticeti_dag::MysticetiEquivocationProof,
    ) -> Result<([u8; 32], u64, u64), IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::MysticetiDag { network, committee } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::mysticeti_dag::MYSTICETI_DAG_ADAPTER_NAME
                    .to_string(),
            }));
        };
        let Some(pinned) = committee else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (offender, round, weight) =
            crate::cross_domain::external::mysticeti_dag::verify_mysticeti_equivocation(
                network, pinned, proof,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "Mysticeti validator {} equivocated at round {round}",
                hex::encode(offender)
            ),
            &format!("stake={weight}"),
        )?;
        Ok((offender, round, weight))
    }

    /// Verify a `BitVM2` `1-of-N` single-step `DisproveScript` fraud proof against
    /// the domain's pinned anchor and freeze the domain.
    ///
    /// WIRING: objective `BitVM2` single-step fraud door freezing `AdapterSpec::BitVmCovenant` domains (wired via `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `BitVmCovenant` domain, unpinned, or `proof` fails single-step fraud
    /// verification.
    pub fn adjudicate_bitvm_disprove(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::bitvm_covenant::DisproveScriptProof,
    ) -> Result<(u32, [u8; 32], [u8; 32]), IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::BitVmCovenant { network, anchor } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::bitvm_covenant::BITVM_COVENANT_ADAPTER_NAME
                    .to_string(),
            }));
        };
        let Some(pinned) = anchor else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (chunk_idx, expected_post, claimed_post) =
            crate::cross_domain::external::bitvm_covenant::verify_disprove_script(
                network, pinned, proof,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "BitVM2 DisproveScript refuted the operator claim over trace {}",
                hex::encode(proof.claim.trace_merkle_root)
            ),
            &format!("chunk={chunk_idx}"),
        )?;
        Ok((chunk_idx, expected_post, claimed_post))
    }

    /// Verify an objective Bullshark `DAG-BFT` equivocation proof (double
    /// availability certification or same-round vertex fork) against the
    /// domain's governance-pinned committee, record an adverse round, and
    /// freeze the domain (`DomainState::Faulted`).
    ///
    /// WIRING: objective `DAG-BFT` equivocation door freezing
    /// `AdapterSpec::DagCertificate` domains (wired via `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `DagCertificate` domain, unpinned, or `proof` fails cryptographic
    /// equivocation verification.
    pub fn adjudicate_dag_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::dag_bft::DagEquivocationProof,
    ) -> Result<crate::cross_domain::external::dag_bft::DagSlashVerdict, IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::DagCertificate { network, committee } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::dag_bft::ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = committee else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let verdict = crate::cross_domain::external::dag_bft::verify_dag_equivocation_proof(
            network, pinned, proof,
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "Bullshark DAG equivocation at epoch {} round {}",
                verdict.epoch, verdict.round
            ),
            &format!("slashed_weight={}", verdict.slashed_weight),
        )?;
        Ok(verdict)
    }

    /// Verify an objective Babylon EOTS equivocation proof (one provider
    /// signing two conflicting epoch votes) against the domain's
    /// governance-pinned epoch-key table and chain id, record an adverse
    /// round, and freeze the domain (`DomainState::Faulted`).
    ///
    /// WIRING: objective Babylon EOTS equivocation door freezing
    /// `AdapterSpec::BabylonEots` domains (wired via
    /// `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `BabylonEots` domain, unpinned, or if the proof does not bind to the
    /// pinned key table.
    pub fn adjudicate_babylon_eots_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::babylon_eots::EotsEquivocationProof,
    ) -> Result<([u8; 32], u64), IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::BabylonEots { pinned, .. } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::babylon_eots::EOTS_ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = pinned else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        crate::cross_domain::external::babylon_eots::verify_eots_equivocation(
            entry.spec.network(),
            pinned,
            proof,
        )
        .map_err(|reason| {
            IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule { rule: reason },
            ))
        })?;
        self.freeze_on_fault(
            key,
            &format!(
                "Babylon EOTS provider {} equivocated under key {}",
                hex::encode(proof.provider),
                hex::encode(proof.eots_key)
            ),
            "extractable one-time key",
        )?;
        Ok((proof.provider, 0))
    }

    /// Verify an objective `HoneyBadgerBFT` Bracha RBC double-root equivocation
    /// proof against the domain's pinned committee and freeze the domain.
    ///
    /// WIRING: objective `HoneyBadgerBFT` equivocation door freezing
    /// `AdapterSpec::HoneyBadgerBft` domains (wired via
    /// `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `HoneyBadgerBft` domain, unpinned, or `proof` fails cryptographic
    /// equivocation verification.
    pub fn adjudicate_honeybadger_rbc_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::honeybadger_bft::RbcEquivocationProof,
    ) -> Result<([u8; 32], u64), IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::HoneyBadgerBft { committee, .. } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::honeybadger_bft::ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = committee else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (offender, weight) =
            crate::cross_domain::external::honeybadger_bft::verify_rbc_equivocation(pinned, proof)
                .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "HoneyBadgerBFT validator {} equivocated in ACS epoch {}",
                hex::encode(offender),
                proof.acs_epoch
            ),
            &format!("weight={weight}"),
        )?;
        Ok((offender, weight))
    }

    /// Verify an objective NEAR Doomslug double-vote or surround-vote approval
    /// slashing proof against the domain's pinned epoch and freeze the domain.
    ///
    /// WIRING: objective NEAR Doomslug equivocation door freezing
    /// `AdapterSpec::NearDoomslugBft` domains (wired via
    /// `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `NearDoomslugBft` domain, unpinned, or `proof` fails verification.
    pub fn adjudicate_near_doomslug_slash(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::near_doomslug::NearApprovalSlashProof,
    ) -> Result<(String, u128), IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::NearDoomslugBft { network, pinned } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::near_doomslug::ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = pinned else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (account_id, stake, kind) =
            crate::cross_domain::external::near_doomslug::verify_near_approval_slash(
                network, pinned, proof,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "NEAR producer {account_id} equivocated at target height {}",
                proof.target_a.max(proof.target_b)
            ),
            &format!("{kind:?}, stake={stake}"),
        )?;
        Ok((account_id, stake))
    }

    /// Verify an objective GRANDPA double-precommit equivocation against the
    /// domain's pinned authority set and freeze the domain.
    ///
    /// WIRING: objective GRANDPA equivocation door freezing
    /// `AdapterSpec::PolkadotGrandpa` domains (wired via
    /// `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `PolkadotGrandpa` domain, unpinned, or `proof` fails verification.
    pub fn adjudicate_grandpa_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::polkadot_grandpa::GrandpaEquivocationProof,
    ) -> Result<crate::cross_domain::external::polkadot_grandpa::GrandpaSlashedAuthority, IntakeError>
    {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::PolkadotGrandpa { network, pinned } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::polkadot_grandpa::ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = pinned else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let slashed =
            crate::cross_domain::external::polkadot_grandpa::adjudicate_grandpa_equivocation(
                network, pinned, proof,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "GRANDPA authority {} double-precommitted at set_id {} round {}",
                hex::encode(slashed.authority_pubkey),
                slashed.set_id,
                slashed.round
            ),
            &format!("weight={}", slashed.slashed_weight),
        )?;
        Ok(slashed)
    }

    /// Verify an objective Avalanche Warp contradiction (one validator
    /// signing two block hashes at one height) against the domain's pinned
    /// P-Chain table and freeze the domain. No bond is charged: P-Chain
    /// staking does not slash principal.
    ///
    /// WIRING: objective Warp contradiction door freezing
    /// `AdapterSpec::AvalancheWarp` domains (wired via
    /// `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not an
    /// `AvalancheWarp` domain, unpinned, or `proof` fails verification.
    pub fn adjudicate_avalanche_warp_contradiction(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::avalanche_warp::AvalancheWarpContradictionProof,
    ) -> Result<
        crate::cross_domain::external::avalanche_warp::AvalancheContradictedValidator,
        IntakeError,
    > {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::AvalancheWarp { network, pinned } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::avalanche_warp::ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = pinned else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let offender =
            crate::cross_domain::external::avalanche_warp::adjudicate_avalanche_warp_contradiction(
                network, pinned, proof,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "Avalanche validator {} signed two Warp block hashes at height {}",
                hex::encode(offender.node_id),
                offender.height
            ),
            &format!("weight={}", offender.offending_weight),
        )?;
        Ok(offender)
    }

    /// Convicts a validator of the pinned `Jolteon` epoch of `key` on `proof`
    /// and freezes the domain (`ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not an
    /// `AptosJolteonBft` domain, unpinned, or `proof` convicts nobody.
    pub fn adjudicate_jolteon_equivocation(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::aptos_jolteon_bft::JolteonEquivocationProof,
    ) -> Result<([u8; 32], u64), IntakeError> {
        use crate::cross_domain::external::aptos_jolteon_bft::{
            verify_jolteon_equivocation, APTOS_JOLTEON_ADAPTER_NAME,
        };
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::AptosJolteonBft { network, pinned } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: APTOS_JOLTEON_ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = pinned else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let (offender, power) = verify_jolteon_equivocation(network, pinned, proof)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "Jolteon validator {} voted twice in epoch {} round {}",
                hex::encode(offender),
                proof.epoch,
                proof.round
            ),
            &format!("voting_power={power}"),
        )?;
        Ok((offender, power))
    }

    /// Convicts the pinned data-availability committee of `key` on `proof` and
    /// freezes the domain (`ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `DataAvailability` domain, unpinned, or `proof` convicts nobody.
    pub fn adjudicate_da_fault(
        &mut self,
        key: &DomainKey,
        proof: &crate::cross_domain::external::da_sampling::DaFaultProof,
    ) -> Result<crate::cross_domain::external::da_sampling::DaFault, IntakeError> {
        use crate::cross_domain::external::da_sampling::{
            adjudicate_da_fault, DaFaultKind, ADAPTER_NAME,
        };
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::DataAvailability { network, committee } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: ADAPTER_NAME.to_string(),
            }));
        };
        let Some(pinned) = committee else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        let fault = adjudicate_da_fault(network, pinned, proof)
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let offence = match proof.kind {
            DaFaultKind::HeaderEquivocation { .. } => "DA committee signed two data roots",
            DaFaultKind::AxisCellMismatch { .. } => "DA committee certified a split square",
        };
        self.freeze_on_fault(
            key,
            &format!("{offence} at height {}", fault.height),
            &format!("signers={} weight={}", fault.offenders.len(), fault.weight),
        )?;
        Ok(fault)
    }

    /// Verify an objective `PoSpace+VDF` double-signage equivocation proof
    /// against the domain's network and its pinned attestor key, then freeze
    /// the domain. An anchor that pins no attestor has nobody to accuse, and
    /// no anchor pins one while its signature profile is retired, so today
    /// the door refuses every proof.
    ///
    /// WIRING: objective `PoSpace+VDF` double-signage door freezing
    /// `AdapterSpec::PoSpaceVdf` domains (wired via
    /// `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `PoSpaceVdf` domain, pins no anchor or no attestor, or if the proof is
    /// signed by a key other than the pinned attestor or fails cryptographic
    /// verification.
    pub fn adjudicate_pospace_double_signage(
        &mut self,
        key: &DomainKey,
        first: &crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage,
        second: &crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage,
    ) -> Result<[u8; 32], IntakeError> {
        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::PoSpaceVdf { network, pinned } = &entry.spec else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: crate::cross_domain::external::pospace_vdf::POSPACE_VDF_ADAPTER_NAME
                    .to_string(),
            }));
        };
        let Some(pinned) = pinned else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        // Two signatures of one key accuse only that key. Without a pinned
        // attestor it could be anybody's, and anybody could freeze the domain
        // with a key made for the purpose.
        let Some(expected_pk) = &pinned.pq_attestor_pubkey else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        if &first.signer_pq_pubkey != expected_pk {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                    rule: "PoSpace double-signage signer does not match pinned attestor"
                        .to_string(),
                },
            )));
        }
        let verified =
            crate::cross_domain::external::pospace_vdf::verify_double_signage_equivocation(
                network, first, second,
            )
            .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "PoSpace+VDF attestor {} double-signed sub-slot {} signage {}",
                hex::encode(verified.offender_key_digest),
                verified.sub_slot,
                verified.signage_index
            ),
            "pinned attestor",
        )?;
        Ok(verified.offender_key_digest)
    }

    /// Verify an objective ICS-07 `Tendermint`/`CometBFT` misbehaviour proof
    /// (double-sign equivocation or BFT time violation) against the domain's
    /// governance-pinned `chain_id` and
    /// `validator_set_hash`, record an adverse round, and freeze the domain
    /// (`DomainState::Faulted`).
    ///
    /// WIRING: objective `Tendermint`/`CometBFT` equivocation door freezing
    /// `AdapterSpec::TendermintCommit` domains (wired via `ExternalDomainTx::SubmitFaultProof`).
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if `key` is unknown, not serving, not a
    /// `TendermintCommit` domain, unpinned, if `trusted` does not match the
    /// pinned `chain_id` and `validator_set_hash`, or if `evidence` fails
    /// ICS-07 misbehaviour verification.
    pub fn adjudicate_tendermint_misbehaviour(
        &mut self,
        key: &DomainKey,
        trusted: &crate::cross_domain::external::tendermint::TrustedTendermintState,
        params: &crate::cross_domain::external::tendermint::TendermintLightParams,
        evidence: &crate::cross_domain::external::tendermint::TendermintMisbehaviour,
        now_secs: u64,
    ) -> Result<
        crate::cross_domain::external::tendermint::VerifiedTendermintMisbehaviour,
        IntakeError,
    > {
        use subtle::ConstantTimeEq;

        let (entry, expected_name) = self.serving_entry(key)?;
        let AdapterSpec::TendermintCommit {
            chain_id,
            validator_set_hash,
            ..
        } = &entry.spec
        else {
            return Err(IntakeError::Registry(RegistryError::DescriptorMismatch {
                expected: expected_name.to_string(),
                found: "tendermint-commit".to_string(),
            }));
        };
        let Some(pinned_hash) = validator_set_hash else {
            return Err(IntakeError::CommitteeNotPinned);
        };
        if trusted.chain_id != *chain_id {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                    rule: format!(
                        "trusted Tendermint state chain_id {} does not match pinned {}",
                        trusted.chain_id, chain_id
                    ),
                },
            )));
        }
        let supplied_hash = crate::cross_domain::external::tendermint::validator_set_commitment(
            &trusted.validators,
        );
        if !bool::from(supplied_hash.ct_eq(pinned_hash)) {
            return Err(IntakeError::Registry(RegistryError::Adapter(
                crate::cross_domain::external::spec::AdapterError::ConsensusRule {
                    rule:
                        "trusted Tendermint validator set does not match pinned validator_set_hash"
                            .to_string(),
                },
            )));
        }
        let trusted = crate::cross_domain::external::tendermint::trust_from_pin(
            trusted, params, evidence, now_secs,
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        let verdict = crate::cross_domain::external::tendermint::verify_tendermint_misbehaviour(
            &trusted, params, evidence, now_secs,
        )
        .map_err(|e| IntakeError::Registry(RegistryError::Adapter(e)))?;
        self.freeze_on_fault(
            key,
            &format!(
                "Tendermint/CometBFT {:?} at height {}",
                verdict.kind, verdict.header_1_height
            ),
            &format!("culprit_power={}", verdict.culprit_trusted_power),
        )?;
        Ok(verdict)
    }
}

/// Test-only tables over every [`AdapterSpec`] variant.
///
/// The declared position of a variant is its bincode index in persisted
/// consensus state and its first byte in the signed registration preimage.
/// [`variant_table::declared_index`] matches without a wildcard, so a variant
/// appended to the enum does not compile until it has a row here, and
/// [`variant_table::every_variant_unpinned`] is checked against it, so the
/// list cannot silently skip one.
#[cfg(test)]
pub(crate) mod variant_table {
    use super::AdapterSpec;

    /// Every variant name, in declaration order.
    pub(crate) const VARIANT_NAMES: [&str; 31] = [
        "EthereumSync",
        "ZkVm",
        "BitcoinSpv",
        "TendermintCommit",
        "DataAvailability",
        "HotStuffQc",
        "DagCertificate",
        "CasperFfg",
        "MysticetiDag",
        "BitVmCovenant",
        "SolanaTowerBft",
        "PoSpaceVdf",
        "AptosJolteonBft",
        "NearDoomslugBft",
        "ChainKeyNiDkg",
        "BabylonEots",
        "NipopowSuperblock",
        "Ghostdag",
        "HoneyBadgerBft",
        "HeterogeneousMultiProver",
        "StarkValidityRollup",
        "AuxPowPop",
        "BasedPreconf",
        "MinaSuccinctRecursive",
        "OuroborosMithril",
        "RestakingAvs",
        "SimplexBft",
        "StellarScp",
        "TonCatchainBft",
        "PolkadotGrandpa",
        "AvalancheWarp",
    ];

    /// The declared position of `spec`'s variant.
    pub(crate) fn declared_index(spec: &AdapterSpec) -> usize {
        match spec {
            AdapterSpec::EthereumSync { .. } => 0,
            AdapterSpec::ZkVm { .. } => 1,
            AdapterSpec::BitcoinSpv { .. } => 2,
            AdapterSpec::TendermintCommit { .. } => 3,
            AdapterSpec::DataAvailability { .. } => 4,
            AdapterSpec::HotStuffQc { .. } => 5,
            AdapterSpec::DagCertificate { .. } => 6,
            AdapterSpec::CasperFfg { .. } => 7,
            AdapterSpec::MysticetiDag { .. } => 8,
            AdapterSpec::BitVmCovenant { .. } => 9,
            AdapterSpec::SolanaTowerBft { .. } => 10,
            AdapterSpec::PoSpaceVdf { .. } => 11,
            AdapterSpec::AptosJolteonBft { .. } => 12,
            AdapterSpec::NearDoomslugBft { .. } => 13,
            AdapterSpec::ChainKeyNiDkg { .. } => 14,
            AdapterSpec::BabylonEots { .. } => 15,
            AdapterSpec::NipopowSuperblock { .. } => 16,
            AdapterSpec::Ghostdag { .. } => 17,
            AdapterSpec::HoneyBadgerBft { .. } => 18,
            AdapterSpec::HeterogeneousMultiProver { .. } => 19,
            AdapterSpec::StarkValidityRollup { .. } => 20,
            AdapterSpec::AuxPowPop { .. } => 21,
            AdapterSpec::BasedPreconf { .. } => 22,
            AdapterSpec::MinaSuccinctRecursive { .. } => 23,
            AdapterSpec::OuroborosMithril { .. } => 24,
            AdapterSpec::RestakingAvs { .. } => 25,
            AdapterSpec::SimplexBft { .. } => 26,
            AdapterSpec::StellarScp { .. } => 27,
            AdapterSpec::TonCatchainBft { .. } => 28,
            AdapterSpec::PolkadotGrandpa { .. } => 29,
            AdapterSpec::AvalancheWarp { .. } => 30,
        }
    }

    /// The variant name of `spec`.
    pub(crate) fn variant_name(spec: &AdapterSpec) -> &'static str {
        VARIANT_NAMES[declared_index(spec)]
    }

    /// One spec of every variant with its pin left out, in declaration order.
    pub(crate) fn every_variant_unpinned() -> Vec<AdapterSpec> {
        let n = |s: &str| s.to_string();
        vec![
            AdapterSpec::EthereumSync {
                network: n("ethereumsync"),
                committee: None,
            },
            AdapterSpec::ZkVm {
                network: n("zkvm"),
                program_hash: None,
                chain_id: None,
            },
            AdapterSpec::BitcoinSpv {
                network: n("bitcoinspv"),
                anchor: None,
            },
            AdapterSpec::TendermintCommit {
                network: n("tendermint"),
                chain_id: n("chain"),
                validator_set_hash: None,
            },
            AdapterSpec::DataAvailability {
                network: n("dataavailability"),
                committee: None,
            },
            AdapterSpec::HotStuffQc {
                network: n("hotstuffqc"),
                committee: None,
            },
            AdapterSpec::DagCertificate {
                network: n("dagcertificate"),
                committee: None,
            },
            AdapterSpec::CasperFfg {
                network: n("casperffg"),
                committee: None,
            },
            AdapterSpec::MysticetiDag {
                network: n("mysticetidag"),
                committee: None,
            },
            AdapterSpec::BitVmCovenant {
                network: n("bitvmcovenant"),
                anchor: None,
            },
            AdapterSpec::SolanaTowerBft {
                network: n("solanatowerbft"),
                pinned: None,
            },
            AdapterSpec::PoSpaceVdf {
                network: n("pospacevdf"),
                pinned: None,
            },
            AdapterSpec::AptosJolteonBft {
                network: n("aptosjolteonbft"),
                pinned: None,
            },
            AdapterSpec::NearDoomslugBft {
                network: n("neardoomslugbft"),
                pinned: None,
            },
            AdapterSpec::ChainKeyNiDkg {
                network: n("chainkeynidkg"),
                pinned: None,
            },
            AdapterSpec::BabylonEots {
                network: n("babyloneots"),
                pinned: None,
            },
            AdapterSpec::NipopowSuperblock {
                network: n("nipopowsuperblock"),
                genesis: None,
            },
            AdapterSpec::Ghostdag {
                network: n("ghostdag"),
                anchor: None,
            },
            AdapterSpec::HoneyBadgerBft {
                network: n("honeybadgerbft"),
                committee: None,
            },
            AdapterSpec::HeterogeneousMultiProver {
                network: n("heterogeneousmultiprover"),
                pinned: None,
            },
            AdapterSpec::StarkValidityRollup {
                network: n("starkvalidityrollup"),
                pinned: None,
            },
            AdapterSpec::AuxPowPop {
                network: n("auxpowpop"),
                pinned: None,
            },
            AdapterSpec::BasedPreconf {
                network: n("basedpreconf"),
                pinned: None,
            },
            AdapterSpec::MinaSuccinctRecursive {
                network: n("minasuccinctrecursive"),
                pinned: None,
            },
            AdapterSpec::OuroborosMithril {
                network: n("ouroborosmithril"),
                pinned: None,
            },
            AdapterSpec::RestakingAvs {
                network: n("restakingavs"),
                pinned: None,
            },
            AdapterSpec::SimplexBft {
                network: n("simplexbft"),
                pinned: None,
            },
            AdapterSpec::StellarScp {
                network: n("stellarscp"),
                pinned: None,
            },
            AdapterSpec::TonCatchainBft {
                network: n("toncatchainbft"),
                pinned: None,
            },
            AdapterSpec::PolkadotGrandpa {
                network: n("polkadotgrandpa"),
                pinned: None,
            },
            AdapterSpec::AvalancheWarp {
                network: n("avalanchewarp"),
                pinned: None,
            },
        ]
    }

    /// One pinned spec of every family whose pin travels inline in the spec,
    /// each pin non-degenerate so the built adapter reports a trust anchor.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn inline_pinned_family_specs() -> Vec<AdapterSpec> {
        use crate::cross_domain::external::{
            aptos_jolteon_bft::{JolteonValidator, PinnedJolteonEpochState},
            auxpow_pop::PinnedAuxPowAnchor,
            avalanche_warp::{AvalancheSubnetValidator, PinnedAvalancheSubnet},
            based_preconf::{BasedPreconfValidator, PinnedBasedPreconfCommittee},
            chain_key_ni_dkg::PinnedChainKeyRoot,
            heterogeneous_multiprover::{
                MultiProverCommitteeMember, PinnedFaultProposer, PinnedMultiProverConfig,
            },
            mina_recursive::PinnedSuccinctGenesis,
            near_doomslug::{NearBlockProducer, PinnedNearEpoch},
            ouroboros_mithril::{EpochSigner, EpochStake, PinnedPraosEpochs},
            polkadot_grandpa::{GrandpaAuthority, PinnedGrandpaSet},
            pospace_vdf::PinnedPoSpaceAnchor,
            restaking_avs::{AvsQuorumMember, PinnedRestakingAvsSet, RestakedOperator},
            simplex_bft::{PinnedSimplexCommittee, SimplexValidator},
            solana_tower_bft::{PinnedSolEpoch, SolanaValidator},
            stark_validity_rollup::PinnedStarkRollupConfig,
            stellar_fba::{PinnedScpTier, ScpQuorumSet, ScpValidatorNode},
            ton_catchain::{PinnedTonMasterchainAnchor, TonValidator},
        };
        let h = |b: u8| [b; 32];
        vec![
            AdapterSpec::SolanaTowerBft {
                network: "solana-mainnet".to_string(),
                pinned: Some(PinnedSolEpoch {
                    genesis_hash_hex: "4w4".repeat(20),
                    epoch: 1,
                    first_slot: 0,
                    last_slot: 432_000,
                    has_bonded_slash_escrow: true,
                    validators: vec![SolanaValidator {
                        vote_account: h(1),
                        stake_lamports: 10,
                        ed25519_pubkey: h(2),
                        pq_pubkey: Vec::new(),
                    }],
                }),
            },
            AdapterSpec::PoSpaceVdf {
                network: "chia-mainnet".to_string(),
                pinned: Some(PinnedPoSpaceAnchor {
                    genesis_challenge: h(3),
                    genesis_height: 7,
                    min_plot_k: 20,
                    min_iterations_per_block: 1,
                    max_iterations_per_block: 1_000_000,
                    required_depth: 2000,
                    min_cumulative_weight: 2_000,
                    require_pq_attestation: false,
                    pq_attestor_pubkey: None,
                }),
            },
            AdapterSpec::AptosJolteonBft {
                network: "aptos-mainnet".to_string(),
                pinned: Some(PinnedJolteonEpochState {
                    epoch: 5,
                    validators: vec![JolteonValidator {
                        ed25519_pubkey: h(4),
                        voting_power: 1,
                        pq_pubkey: vec![0x02],
                    }],
                }),
            },
            AdapterSpec::NearDoomslugBft {
                network: "near-mainnet".to_string(),
                pinned: Some(PinnedNearEpoch {
                    epoch_id: h(5),
                    next_epoch_id: h(6),
                    next_bp_hash: h(7),
                    block_producers: vec![NearBlockProducer {
                        account_id: "prod.near".to_string(),
                        ed25519_pubkey: h(8),
                        stake: 100,
                        pq_pubkey: Vec::new(),
                    }],
                }),
            },
            AdapterSpec::ChainKeyNiDkg {
                network: "ic-mainnet".to_string(),
                pinned: Some(PinnedChainKeyRoot {
                    subnet_id: h(9),
                    root_bls_pubkey: vec![0x0a],
                    root_pq_pubkey: vec![0x0b],
                    dkg_interval_length: 100,
                    min_registry_version: 1,
                }),
            },
            AdapterSpec::HeterogeneousMultiProver {
                network: "multiprover-mainnet".to_string(),
                pinned: Some(PinnedMultiProverConfig {
                    stark_program_hash: h(0x0d),
                    chain_id: 1,
                    challenge_window_secs: 3600,
                    min_fault_bond_atoms: 100,
                    fault_proposers: vec![PinnedFaultProposer {
                        ed25519_pk: h(0x0e),
                        pq_pk: vec![0x0f],
                    }],
                    expected_measurement: h(0x10),
                    committee: vec![MultiProverCommitteeMember {
                        ed25519_pk: h(0x11),
                        pq_pk: vec![0x12],
                        weight: 1,
                    }],
                    require_canonical_stark_set: true,
                    require_pq_leg: false,
                }),
            },
            AdapterSpec::StarkValidityRollup {
                network: "starknet-mainnet".to_string(),
                pinned: Some(PinnedStarkRollupConfig {
                    network_id: "starknet-mainnet".to_string(),
                    chain_id: 534_352,
                    pinned_program_hash: h(0x16),
                    trusted_batch_number: 100,
                    trusted_state_root: h(0x17),
                    expected_forced_queue_head: h(0x18),
                    max_forced_inclusion_lag_batches: 128,
                    require_canonical_program: true,
                }),
            },
            AdapterSpec::AuxPowPop {
                network: "auxpow-mainnet".to_string(),
                pinned: Some(PinnedAuxPowAnchor {
                    aux_chain_id: 1,
                    trusted_parent_hash: h(0x21),
                    max_target_bits: 0x1d00_ffff,
                    min_cumulative_work: h(0x01),
                    min_confirmations: 6,
                    pop_signers: Vec::new(),
                }),
            },
            AdapterSpec::BasedPreconf {
                network: "based-mainnet".to_string(),
                pinned: Some(PinnedBasedPreconfCommittee {
                    epoch: 1,
                    l1_chain_id: 1,
                    require_focil: true,
                    members: vec![BasedPreconfValidator {
                        ed25519_pubkey: h(0x22),
                        voting_weight: 10,
                        pq_pubkey: Vec::new(),
                    }],
                }),
            },
            AdapterSpec::MinaSuccinctRecursive {
                network: "mina-mainnet".to_string(),
                pinned: Some(PinnedSuccinctGenesis {
                    genesis_state_hash: h(0x23),
                    genesis_staking_ledger_root: h(0x24),
                    step_program_hash: h(0x25),
                    slots_per_sub_window: 7,
                    slots_per_epoch: 7_140,
                    min_window_density_slots: 33,
                    aggregator_ed25519_pubkey: h(0x26),
                }),
            },
            AdapterSpec::OuroborosMithril {
                network: "cardano-mainnet".to_string(),
                pinned: Some(PinnedPraosEpochs {
                    chain_id: 764_824_073,
                    epochs: vec![EpochStake {
                        epoch: 500,
                        signers: vec![EpochSigner {
                            public_key: h(0x27),
                            stake: 1_000,
                        }],
                    }],
                }),
            },
            AdapterSpec::RestakingAvs {
                network: "avs-mainnet".to_string(),
                pinned: Some(PinnedRestakingAvsSet {
                    epoch: 1,
                    min_withdrawal_delay: 100,
                    max_shared_avs_per_operator: 3,
                    min_effective_restaked_stake: 1_000,
                    native_validators: vec![AvsQuorumMember {
                        ed25519_pubkey: h(0x28),
                        stake_weight: 10,
                        pq_pubkey: Vec::new(),
                    }],
                    restaked_operators: vec![RestakedOperator {
                        ed25519_pubkey: h(0x29),
                        raw_stake: 5_000,
                        shared_avs_count: 1,
                        pq_pubkey: Vec::new(),
                    }],
                    eots_providers: Vec::new(),
                }),
            },
            AdapterSpec::SimplexBft {
                network: "simplex-mainnet".to_string(),
                pinned: Some(PinnedSimplexCommittee {
                    epoch: 1,
                    validators: vec![SimplexValidator {
                        ed25519_pubkey: h(0x2a),
                        stake_weight: 10,
                        pq_pubkey: Vec::new(),
                    }],
                }),
            },
            AdapterSpec::StellarScp {
                network: "stellar-pubnet".to_string(),
                pinned: Some(PinnedScpTier {
                    network_passphrase: "Public Global Stellar Network ; September 2015"
                        .to_string(),
                    has_bonded_slash_escrow: false,
                    nodes: vec![ScpValidatorNode {
                        ed25519_pubkey: h(0x2b),
                        quorum_set: ScpQuorumSet {
                            threshold: 1,
                            validators: vec![h(0x2b)],
                            inner_sets: Vec::new(),
                        },
                        pq_pubkey: Vec::new(),
                    }],
                }),
            },
            AdapterSpec::TonCatchainBft {
                network: "ton-mainnet".to_string(),
                pinned: Some(PinnedTonMasterchainAnchor {
                    key_block_seqno: 1,
                    utime_since: 1_000,
                    utime_until: 2_000,
                    workchain_id: 0,
                    account_prefix: 0,
                    validators: vec![TonValidator {
                        ed25519_pubkey: h(0x2c),
                        weight: 10,
                        pq_pubkey: Vec::new(),
                    }],
                }),
            },
            AdapterSpec::PolkadotGrandpa {
                network: "polkadot-mainnet".to_string(),
                pinned: Some(PinnedGrandpaSet {
                    set_id: 1,
                    authorities: vec![GrandpaAuthority {
                        authority_id: "grandpa-0".to_string(),
                        ed25519_pubkey: h(0x2d),
                        weight: 10,
                    }],
                    has_slashable_bond_escrow: false,
                }),
            },
            AdapterSpec::AvalancheWarp {
                network: "avalanche-mainnet".to_string(),
                pinned: Some(PinnedAvalancheSubnet {
                    network_id: 1,
                    subnet_id: h(0x3a),
                    blockchain_id: h(0x3b),
                    p_chain_height: 1,
                    quorum_numerator: 67,
                    quorum_denominator: 100,
                    validators: vec![AvalancheSubnetValidator {
                        node_id: [0x3c; 20],
                        bls_pubkey: vec![0x3d; 96],
                        weight: 10,
                    }],
                }),
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_domain::external::ethereum::layout;
    use crate::cross_domain::external::quorum::{DisputeBehavior, LowParticipantsBehavior};
    use crate::cross_domain::external::spec::AdapterId;

    fn addr(b: u8) -> Address {
        Address([b; 32])
    }

    /// The same strict test verifier the framework tests use: refuses the
    /// corruptions the probes inject, without pairing arithmetic. The
    /// production `PairingBls` cannot serve here because the fixture payload
    /// carries no real curve points; its own behaviour is pinned separately
    /// below.
    struct StrictTestBls;

    impl BlsVerifier for StrictTestBls {
        fn verify_aggregate(
            &self,
            _signing_root: &[u8; 32],
            aggregate_pubkey: &[u8],
            signature: &[u8],
            participants: u64,
        ) -> Result<(), String> {
            if participants == 0 {
                return Err("nobody signed".to_string());
            }
            if signature.iter().all(|b| *b == 0) {
                return Err("signature is not a valid curve point".to_string());
            }
            if aggregate_pubkey.iter().all(|b| *b == 0) {
                return Err("public key is not a valid curve point".to_string());
            }
            Ok(())
        }

        fn sync_committee_closed(&self) -> bool {
            false
        }
    }

    fn eth_spec() -> AdapterSpec {
        AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            // The happy-path tests pin the committee the
            // golden sample carries ([0x11; 96], period 0).
            committee: Some(crate::cross_domain::external::ethereum::PinnedCommittee {
                period: 0,
                aggregate_pubkey: vec![0x11; 96],
                next_committee_root: [0xbb; 32],
            }),
        }
    }

    /// A well-formed sync-committee evidence sample against the fixture
    /// layout, mirroring the framework's own golden builder.
    fn golden_for(spec: &AdapterSpec) -> RawConsensusEvidence {
        let committee = crate::cross_domain::external::ethereum::PinnedCommittee {
            period: 0,
            aggregate_pubkey: vec![0x11; 96],
            next_committee_root: [0xbb; 32],
        };
        let payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
            64,
            128,
            0,
            &committee,
            &[0x22; 96],
            &[0xff; 64],
            [0xcc; 32],
        );
        let adapter = spec.build(Some(Box::new(StrictTestBls)), None);
        RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: 2,
            network: "testnet".to_string(),
            payload,
            declared_height: 64,
            declared_root: [0xcc; 32],
            submitter: addr(1),
        }
    }

    fn versions_for(spec: &AdapterSpec) -> VersionPolicy {
        let adapter = spec.build(Some(Box::new(StrictTestBls)), None);
        let desc = adapter.descriptor();
        let ev_ver = desc
            .accepted_evidence_versions
            .first()
            .copied()
            .unwrap_or(2);
        VersionPolicy::single(desc.id, ev_ver, 0)
    }

    fn register(state: &mut IntakeState) -> DomainKey {
        let spec = eth_spec();
        if let AdapterSpec::EthereumSync {
            network,
            committee: Some(committee),
        } = &spec
        {
            state.pin_ethereum_committee(network.clone(), committee.clone());
        }
        let golden = golden_for(&spec);
        let versions = versions_for(&spec);
        let economics = IntakeState::conservative_economics(1_000_000);
        state
            .register_domain(
                RegistrationRequest {
                    spec,
                    policy: VerificationPolicy::strict(1_000),
                    economics,
                    versions,
                    bond_atoms: economics_bond(),
                    poster: addr(9),
                    golden,
                },
                Some(Box::new(StrictTestBls)),
            )
            .expect("registration must pass end to end")
    }

    fn economics_bond() -> u128 {
        IntakeState::conservative_economics(1_000_000).required_bond_atoms()
    }

    #[test]
    fn registration_runs_admission_and_stores_a_rebuildable_entry() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let entry = state.entries.get(&key).expect("the entry must be stored");
        assert!(
            entry.admission.admitted,
            "the stored report must be the passing one"
        );
        assert!(
            entry.admission.golden_verified,
            "a passing admission implies a verified golden"
        );
        assert_eq!(entry.golden.network, "testnet");
        assert!(state.registry.domain(&key).is_some());
    }

    #[test]
    fn an_ethereum_spec_without_bls_is_refused_before_admission() {
        let mut state = IntakeState::new();
        let spec = eth_spec();
        let golden = golden_for(&spec);
        let versions = versions_for(&spec);
        let economics = IntakeState::conservative_economics(1_000_000);
        let err = state
            .register_domain(
                RegistrationRequest {
                    spec,
                    policy: VerificationPolicy::strict(1_000),
                    economics,
                    versions,
                    bond_atoms: economics_bond(),
                    poster: addr(9),
                    golden,
                },
                None,
            )
            .unwrap_err();
        assert_eq!(err, IntakeError::MissingBlsVerifier);
    }

    #[test]
    fn economics_that_reward_lying_are_refused_at_the_door() {
        let mut state = IntakeState::new();
        let spec = eth_spec();
        if let AdapterSpec::EthereumSync {
            network,
            committee: Some(committee),
        } = &spec
        {
            state.pin_ethereum_committee(network.clone(), committee.clone());
        }
        let golden = golden_for(&spec);
        let versions = versions_for(&spec);
        // A fee above the full ceiling: lying pays even if the whole bond is
        // taken. The framework's bond check alone would admit this.
        let economics = DomainEconomics {
            routing_ceiling_atoms: 1_000,
            fee: ProverFee {
                base_atoms: 10_000,
                value_bps: 0,
            },
            challenge: ChallengeReward {
                bps_of_slash: 500,
                floor_atoms: 1,
            },
            unbonding_heights: 10,
        };
        let err = state
            .register_domain(
                RegistrationRequest {
                    spec,
                    policy: VerificationPolicy::strict(1_000),
                    bond_atoms: economics.required_bond_atoms(),
                    economics,
                    versions,
                    poster: addr(9),
                    golden,
                },
                Some(Box::new(StrictTestBls)),
            )
            .unwrap_err();
        assert_eq!(err, IntakeError::DishonestEconomics);
    }

    #[test]
    fn evidence_for_an_unregistered_domain_is_refused_by_name() {
        let mut state = IntakeState::new();
        let spec = eth_spec();
        let evidence = golden_for(&spec);
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert_eq!(err, IntakeError::UnknownDomain);
    }

    #[test]
    fn submitted_evidence_reaches_the_framework_registry_and_its_rules() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        // The golden itself: submitter is not bonded as a prover, so the
        // registry's prover rule must fire - proof that submission is going
        // through the framework's checks, not around them.
        let spec = eth_spec();
        let evidence = golden_for(&spec);
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert!(
            matches!(err, IntakeError::Registry(RegistryError::UnknownProver(_))),
            "expected the registry's prover gate, got: {err:?}"
        );
        // The refusal is state: the domain's refusal counter moved.
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(reg.record.attestations_refused, 1);
    }

    #[test]
    fn the_state_digest_moves_with_the_state_and_only_with_the_state() {
        let mut a = IntakeState::new();
        let b = IntakeState::new();
        let empty_a = a.state_digest().expect("digest");
        let empty_b = b.state_digest().expect("digest");
        assert_eq!(empty_a, empty_b, "two empty intakes must agree");
        register(&mut a);
        let registered = a.state_digest().expect("digest");
        assert_ne!(empty_a, registered, "registration must move the digest");
    }

    #[test]
    fn the_registry_clock_only_moves_forward() {
        let mut state = IntakeState::new();
        state.on_block_committed(10);
        state.on_block_committed(5);
        assert_eq!(
            state.registry.height(),
            10,
            "a lower height must not rewind the clock"
        );
    }

    #[test]
    fn conservative_economics_keep_honesty_cheaper_across_the_range() {
        for ceiling in [1_000, 1_000_000, 1_000_000_000] {
            let economics = IntakeState::conservative_economics(ceiling);
            assert!(honesty_is_cheaper_across_the_range(&economics), "{ceiling}");
        }
    }

    // --- PairingBls: the production pairing check's own gates ---

    #[test]
    fn pairing_bls_refuses_zero_participants_and_bad_lengths() {
        let bls = PairingBls;
        assert!(bls
            .verify_aggregate(&[0; 32], &[0x11; 48], &[0x22; 96], 0)
            .is_err());
        assert!(bls
            .verify_aggregate(&[0; 32], &[0x11; 47], &[0x22; 96], 1)
            .is_err());
        assert!(bls
            .verify_aggregate(&[0; 32], &[0x11; 48], &[0x22; 95], 1)
            .is_err());
    }

    #[test]
    fn pairing_bls_refuses_a_96_byte_key_with_nonzero_padding() {
        let bls = PairingBls;
        let mut key96 = vec![0u8; 96];
        key96[..48].copy_from_slice(&[0x11; 48]);
        key96[95] = 1;
        let err = bls
            .verify_aggregate(&[0; 32], &key96, &[0x22; 96], 1)
            .unwrap_err();
        assert!(err.contains("zero-padded"), "unexpected refusal: {err}");
    }

    #[test]
    fn pairing_bls_refuses_points_that_do_not_decode() {
        // All-0x11 bytes are not a valid compressed G1 point; the refusal
        // must be the decode gate, not a panic and not a pass.
        let bls = PairingBls;
        let err = bls
            .verify_aggregate(&[0; 32], &[0x11; 48], &[0x22; 96], 1)
            .unwrap_err();
        assert!(
            err.contains("not a valid compressed G1 point"),
            "unexpected refusal: {err}"
        );
    }

    #[test]
    fn pairing_bls_verifies_a_genuine_aggregate_and_refuses_a_forged_root() {
        // A real single-signer aggregate: sk * H(root) verifies against
        // pk = sk * g1. One signer is a degenerate aggregate, which is
        // exactly what makes the fixture honest - the arithmetic is the
        // same sum, with one term.
        use bls12_381::{G1Affine, G1Projective, Scalar};
        let sk = Scalar::from(123_456_789u64);
        let pk = G1Affine::from(G1Projective::generator() * sk);
        let root = [7u8; 32];
        let h = crate::chain::finality::hash_to_g2(&root);
        let sig = bls12_381::G2Affine::from(bls12_381::G2Projective::from(h) * sk);
        let bls = PairingBls;
        bls.verify_aggregate(&root, &pk.to_compressed(), &sig.to_compressed(), 1)
            .expect("a genuine aggregate must verify");
        let forged = [8u8; 32];
        assert!(
            bls.verify_aggregate(&forged, &pk.to_compressed(), &sig.to_compressed(), 1)
                .is_err(),
            "the same signature over another root must refuse"
        );
    }

    #[test]
    fn a_zkvm_spec_builds_without_bls_and_keeps_its_network() {
        let spec = AdapterSpec::ZkVm {
            network: "mainnet".to_string(),
            program_hash: None,
            chain_id: None,
        };
        assert_eq!(spec.network(), "mainnet");
        let adapter = spec.build(None, None);
        assert_eq!(
            adapter.descriptor().id,
            AdapterId::from_name("budzkvm-mainnet")
        );
    }

    // ---- Quorum rounds through the intake, end to end -------------------

    /// Golden-shaped evidence at a fresh height, carried by `submitter`.
    /// Height 128 (attested slot of the golden): finalized slot moves with
    /// it so the adapter derives the declared height.
    fn quorum_evidence(spec: &AdapterSpec, submitter: Address) -> RawConsensusEvidence {
        let mut evidence = golden_for(spec);
        evidence.submitter = submitter;
        evidence
    }

    /// A registered domain with three bonded provers and a strict 2-of-3
    /// quorum policy.
    fn quorum_state() -> (IntakeState, DomainKey) {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        for prover in [addr(2), addr(3)] {
            state
                .bond_prover(&key, prover, economics_bond())
                .expect("bonding a fresh prover must pass");
        }
        state
            .set_quorum_policy(
                &key,
                crate::cross_domain::external::QuorumPolicy::strict(2, 3),
            )
            .expect("policy for a registered domain must install");
        (state, key)
    }

    #[test]
    fn a_quorum_policy_for_an_unregistered_domain_is_refused() {
        let mut state = IntakeState::new();
        let err = state
            .set_quorum_policy(
                &DomainKey::from_parts(&AdapterId::from_name("ghost"), "nowhere"),
                crate::cross_domain::external::QuorumPolicy::strict(2, 3),
            )
            .unwrap_err();
        assert!(matches!(err, IntakeError::UnknownDomain));
    }

    #[test]
    fn a_permissive_quorum_policy_is_refused_at_the_intake() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let mut policy = crate::cross_domain::external::QuorumPolicy::strict(2, 3);
        policy.dispute = DisputeBehavior::AcceptMostCommon;
        let err = state.set_quorum_policy(&key, policy).unwrap_err();
        assert!(matches!(err, IntakeError::PermissiveQuorumPolicy));
        let mut policy = crate::cross_domain::external::QuorumPolicy::strict(2, 3);
        policy.low_participants = LowParticipantsBehavior::AcceptMostCommon;
        let err = state.set_quorum_policy(&key, policy).unwrap_err();
        assert!(matches!(err, IntakeError::PermissiveQuorumPolicy));
    }

    #[test]
    fn a_quorum_policy_that_cannot_decide_safely_is_refused() {
        use crate::cross_domain::external::QuorumPolicy;
        let mut state = IntakeState::new();
        let key = register(&mut state);
        for prover in [addr(2), addr(3)] {
            state
                .bond_prover(&key, prover, economics_bond())
                .expect("bond");
        }
        let cases = [
            QuorumPolicy::strict(0, 3),
            QuorumPolicy::strict(4, 3),
            QuorumPolicy::strict(2, 0),
            QuorumPolicy::strict(1, 3),
            QuorumPolicy::strict(2, 4),
            QuorumPolicy::strict(3, MAX_QUORUM_PARTICIPANTS + 1),
            // Three bonded provers, threshold four.
            QuorumPolicy::strict(4, 5),
        ];
        for policy in cases {
            let err = state.set_quorum_policy(&key, policy).unwrap_err();
            assert!(
                matches!(err, IntakeError::InvalidQuorumPolicy { .. }),
                "policy {policy:?} must be refused, got: {err:?}"
            );
        }
        state
            .set_quorum_policy(&key, QuorumPolicy::strict(2, 3))
            .expect("a strict majority with enough bonded provers installs");
    }

    /// The policy clock at submission is the domain's
    /// accepted tip, not the frozen registration instant.
    #[test]
    fn the_policy_clock_advances_with_the_accepted_tip() {
        assert_eq!(live_policy_clock(100, None), 100, "no tip: keep stored");
        assert_eq!(live_policy_clock(100, Some(50)), 100, "never goes back");
        assert_eq!(
            live_policy_clock(100, Some(175)),
            175,
            "the accepted tip is the live clock - a frozen 100 made max_age dead"
        );
    }

    #[test]
    fn bonding_the_same_prover_twice_is_refused_by_name() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        state
            .bond_prover(&key, addr(2), economics_bond())
            .expect("first bond");
        let err = state
            .bond_prover(&key, addr(2), economics_bond())
            .unwrap_err();
        assert!(
            matches!(
                err,
                IntakeError::Registry(RegistryError::ProverAlreadyBonded(_))
            ),
            "expected the already-bonded refusal, got: {err:?}"
        );
    }

    #[test]
    fn an_insufficient_quorum_bond_is_refused_like_the_posters() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let err = state.bond_prover(&key, addr(2), 1).unwrap_err();
        assert!(
            matches!(
                err,
                IntakeError::Registry(RegistryError::InsufficientBond { .. })
            ),
            "expected the bond rule, got: {err:?}"
        );
    }

    #[test]
    fn the_first_answer_of_a_round_is_pending_not_an_attestation() {
        let (mut state, _key) = quorum_state();
        let spec = eth_spec();
        let evidence = quorum_evidence(&spec, addr(2));
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert!(
            matches!(err, IntakeError::RoundPending),
            "one of two answers must not commit anything, got: {err:?}"
        );
    }

    #[test]
    fn two_matching_answers_commit_the_attestation_once() {
        let (mut state, key) = quorum_state();
        let spec = eth_spec();
        let first = quorum_evidence(&spec, addr(2));
        let second = quorum_evidence(&spec, addr(3));
        let pending = state.submit_evidence(&first, Some(Box::new(StrictTestBls)));
        assert!(matches!(pending, Err(IntakeError::RoundPending)));
        let attestation = state
            .submit_evidence(&second, Some(Box::new(StrictTestBls)))
            .expect("the second matching answer closes the round");
        assert_eq!(attestation.state_root, [0xcc; 32]);
        // The book holds exactly one attestation for the slot, and the
        // domain moved Admitted -> Active on it.
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(reg.record.attestations_accepted, 1);
        assert_eq!(
            reg.record.state,
            crate::cross_domain::external::DomainState::Active
        );
        // The carrier on record is the FIRST prover of the winning claim -
        // arrival order, not the closer.
        let carrier = reg
            .attestation_provers
            .get(&attestation.evidence_digest)
            .copied();
        assert_eq!(
            carrier,
            Some(addr(2)),
            "first carrier is the representative"
        );
    }

    /// an accepted attestation puts the scheme the adapter checked in
    /// the profile, with the weakest class beside it. A domain that has
    /// accepted nothing shows no facts and no class.
    #[test]
    fn the_profile_of_an_accepted_domain_shows_the_observed_scheme() {
        use crate::crypto::facts::{ObservedScheme, QuantumClass};
        use crate::crypto::scheme::SchemeId;
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let before = crate::cross_domain::external::profile_of(
            &state.registry.domain(&key).expect("domain").record,
        );
        assert!(before.crypto_facts.is_empty());
        assert_eq!(before.quantum_class, None);

        state
            .bond_prover(&key, addr(2), economics_bond())
            .expect("bond");
        let evidence = quorum_evidence(&eth_spec(), addr(2));
        state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .expect("a bonded prover's golden evidence is accepted");

        let profile = crate::cross_domain::external::profile_of(
            &state.registry.domain(&key).expect("domain").record,
        );
        let bls = ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG);
        assert_eq!(profile.crypto_facts.count(bls), 1);
        assert_eq!(profile.quantum_class, Some(QuantumClass::Classical));
        assert!(
            profile.summary_line().contains("crypto=bls12-381x1"),
            "got: {}",
            profile.summary_line()
        );
    }

    #[test]
    fn a_second_vote_from_the_same_prover_is_refused_at_the_round() {
        let (mut state, _key) = quorum_state();
        let spec = eth_spec();
        let evidence = quorum_evidence(&spec, addr(2));
        let _ = state.submit_evidence(&evidence, Some(Box::new(StrictTestBls)));
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert!(
            matches!(err, IntakeError::Round(RoundError::DuplicateAnswer)),
            "one bond, one voice - got: {err:?}"
        );
    }

    #[test]
    fn an_unbonded_prover_cannot_enter_a_round() {
        let (mut state, _key) = quorum_state();
        let spec = eth_spec();
        let evidence = quorum_evidence(&spec, addr(77));
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert!(
            matches!(err, IntakeError::Registry(RegistryError::UnknownProver(_))),
            "a boundary refusal must not become a vote, got: {err:?}"
        );
        // And the round holds no entry from the attempt.
        let key = DomainKey::from_parts(&evidence.adapter, &evidence.network);
        let round = state.quorum.round_of(&key, evidence.declared_height);
        assert!(
            round.is_none() || round.is_some_and(|r| r.entries.is_empty()),
            "the refused attempt must not have entered the round"
        );
    }

    #[test]
    fn a_recoverable_split_decides_deterministically() {
        let (mut state, key) = quorum_state();
        let spec = eth_spec();
        let honest_a = quorum_evidence(&spec, addr(2));
        // A rival claim: same well-formed payload, different state root, so
        // the adapter derives a different claim for the same height.
        let mut rival = quorum_evidence(&spec, addr(3));
        crate::cross_domain::external::ethereum::set_deneb_state_root(
            &mut rival.payload,
            [0xdd; 32],
        );
        rival.declared_root = [0xdd; 32];
        // A third, different claim from the bonded poster: three seats, three
        // distinct answers, threshold 2.
        let mut rival_b = quorum_evidence(&spec, addr(9));
        crate::cross_domain::external::ethereum::set_deneb_state_root(
            &mut rival_b.payload,
            [0xee; 32],
        );
        rival_b.declared_root = [0xee; 32];
        let _ = state.submit_evidence(&honest_a, Some(Box::new(StrictTestBls)));
        let _ = state.submit_evidence(&rival, Some(Box::new(StrictTestBls)));
        // 1 vs 1, threshold 2, one seat left: still recoverable, still open.
        let round = state
            .quorum
            .round_of(&key, honest_a.declared_height)
            .expect("round exists");
        assert!(matches!(
            round.state,
            crate::cross_domain::external::RoundState::Open
        ));
        assert!(state.awaits_decision(&key, &addr(2)));
        assert!(
            !state.awaits_decision(&key, &addr(9)),
            "it answered nothing"
        );
        let _ = state.submit_evidence(&rival_b, Some(Box::new(StrictTestBls)));
        // 1 vs 1 vs 1 with every seat taken: no group can reach 2.
        let round = state
            .quorum
            .round_of(&key, honest_a.declared_height)
            .expect("round exists");
        assert!(matches!(
            round.state,
            crate::cross_domain::external::RoundState::Disputed
        ));
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(
            reg.record.state,
            crate::cross_domain::external::DomainState::Faulted,
            "an unrecoverable split must freeze the domain"
        );
        // Nothing ends a disputed round by itself, so it holds nobody's bond.
        for voter in [2, 3, 9] {
            assert!(!state.awaits_decision(&key, &addr(voter)));
        }
        let height = honest_a.declared_height;
        state
            .quorum
            .sweep(crate::cross_domain::external::ROUND_RETENTION_BLOCKS * 2);
        assert!(
            state.quorum.round_of(&key, height).is_some(),
            "the evidence stays for as long as the domain is faulted"
        );
        state.quorum.close_disputes(&key);
        assert!(state.quorum.round_of(&key, height).is_none());
    }

    /// The dispute-to-fault wiring through `IntakeState`
    /// - the branch that calls `mark_faulted` when a round freezes in a
    ///   dispute - had no test through the intake at all. A three-way split
    ///   under a 3-of-3 policy reaches `Disputed` (no group can ever reach the
    ///   threshold), and the domain must come out Faulted.
    #[test]
    fn a_disputed_round_faults_the_domain_through_the_intake() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        for prover in [addr(2), addr(3), addr(4)] {
            state
                .bond_prover(&key, prover, economics_bond())
                .expect("bonding a fresh prover must pass");
        }
        state
            .set_quorum_policy(
                &key,
                crate::cross_domain::external::QuorumPolicy::strict(3, 3),
            )
            .expect("a 3-of-3 policy with three bonded provers installs");
        let spec = eth_spec();
        let a = quorum_evidence(&spec, addr(2));
        let mut b = quorum_evidence(&spec, addr(3));
        crate::cross_domain::external::ethereum::set_deneb_state_root(&mut b.payload, [0xdd; 32]);
        b.declared_root = [0xdd; 32];
        let mut c = quorum_evidence(&spec, addr(4));
        crate::cross_domain::external::ethereum::set_deneb_state_root(&mut c.payload, [0xee; 32]);
        c.declared_root = [0xee; 32];
        let _ = state.submit_evidence(&a, Some(Box::new(StrictTestBls)));
        let _ = state.submit_evidence(&b, Some(Box::new(StrictTestBls)));
        let _ = state.submit_evidence(&c, Some(Box::new(StrictTestBls)));
        let round = state
            .quorum
            .round_of(&key, a.declared_height)
            .expect("round exists");
        assert!(
            matches!(
                round.state,
                crate::cross_domain::external::RoundState::Disputed
            ),
            "three different claims under a 3-of-3 policy must freeze in dispute"
        );
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(
            reg.record.state,
            crate::cross_domain::external::profile::DomainState::Faulted,
            "a disputed round must fault the domain through the intake"
        );
    }

    #[test]
    fn the_carrier_is_the_first_prover_with_the_winning_claim() {
        let (mut state, key) = quorum_state();
        let spec = eth_spec();
        let a = quorum_evidence(&spec, addr(2));
        let b = quorum_evidence(&spec, addr(3));
        let _ = state.submit_evidence(&a, Some(Box::new(StrictTestBls)));
        let _ = state.submit_evidence(&b, Some(Box::new(StrictTestBls)));
        let round = state
            .quorum
            .round_of(&key, a.declared_height)
            .expect("round exists");
        let claim = round.entries[0]
            .attestation
            .as_ref()
            .expect("claim")
            .claim_digest();
        assert_eq!(first_carrier(round, &claim), Some(addr(2)));
        assert_eq!(first_carrier(round, &[0x99; 32]), None);
    }

    #[test]
    fn round_progress_moves_the_state_digest() {
        let (mut state, _key) = quorum_state();
        let before = state.state_digest().expect("digest");
        let spec = eth_spec();
        let evidence = quorum_evidence(&spec, addr(2));
        let _ = state.submit_evidence(&evidence, Some(Box::new(StrictTestBls)));
        let after = state.state_digest().expect("digest");
        assert_ne!(
            before, after,
            "a recorded answer is consensus state and must move the digest"
        );
    }

    /// Provers who carry bad bytes of their own at height after height close
    /// those rounds negatively, and the domain goes on serving.
    #[test]
    fn provers_cannot_freeze_a_domain_with_their_own_bad_evidence() {
        let (mut state, key) = quorum_state();
        let spec = eth_spec();
        for salt in 1..=12u8 {
            for prover in [addr(2), addr(3)] {
                let mut bad = quorum_evidence(&spec, prover);
                bad.declared_height = 64 + 64 * u64::from(salt / 4);
                bad.payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
                    bad.declared_height,
                    bad.declared_height + 64,
                    0,
                    &crate::cross_domain::external::ethereum::PinnedCommittee {
                        period: 0,
                        aggregate_pubkey: vec![0x11; 96],
                        next_committee_root: [0xbb; 32],
                    },
                    // The fixture verifier refuses the zero signature.
                    &[0; 96],
                    &[0xff; 64],
                    [salt; 32],
                );
                bad.declared_root = [salt; 32];
                let answer = state.submit_evidence(&bad, Some(Box::new(StrictTestBls)));
                assert!(
                    matches!(answer, Err(IntakeError::RoundPending)),
                    "salt {salt}: {answer:?}"
                );
            }
        }
        let round = state.quorum.round_of(&key, 64).expect("round");
        assert!(matches!(round.state, RoundState::AgreedRefusal { .. }));
        assert!(state.guard.record_of(&key).is_none());

        // The honest claim at a refused height still wins its round.
        state
            .submit_evidence(
                &quorum_evidence(&spec, addr(9)),
                Some(Box::new(StrictTestBls)),
            )
            .expect_err("one of two");
        state
            .submit_evidence(
                &quorum_evidence(&spec, addr(2)),
                Some(Box::new(StrictTestBls)),
            )
            .expect("two of two");
    }

    /// A registrant cannot put what it carried beyond challenge by changing
    /// the rules, and a decided height survives a second change.
    #[test]
    fn a_new_quorum_rule_keeps_the_book_and_its_carriers() {
        use crate::cross_domain::external::QuorumPolicy;
        let submit = |state: &mut IntakeState, prover: Address| {
            state.submit_evidence(
                &quorum_evidence(&eth_spec(), prover),
                Some(Box::new(StrictTestBls)),
            )
        };
        let mut state = IntakeState::new();
        let key = register(&mut state);
        for prover in [addr(2), addr(3)] {
            state
                .bond_prover(&key, prover, economics_bond())
                .expect("bond");
        }
        let carried = submit(&mut state, addr(9)).expect("one prover's word");
        state
            .set_quorum_policy(&key, QuorumPolicy::strict(2, 3))
            .expect("policy");
        let decided = |state: &IntakeState| {
            state
                .registry
                .domain(&key)
                .expect("domain")
                .is_quorum_decided(
                    carried.height,
                    carried.evidence_version,
                    &carried.state_root,
                )
        };
        assert!(!decided(&state));

        // The carrier still answers for it.
        let mut liable = state.clone();
        let (taken, _) = liable
            .registry
            .slash(&key, addr(9), carried.evidence_digest, 1_000, addr(7))
            .expect("the claim is in the book");
        assert!(taken > 0);

        // A round confirms it; the first carrier stays the one who answers.
        assert!(matches!(
            submit(&mut state, addr(9)),
            Err(IntakeError::RoundPending)
        ));
        submit(&mut state, addr(2)).expect("two of three");
        assert!(decided(&state));
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(
            reg.attestation_provers.get(&carried.evidence_digest),
            Some(&addr(9))
        );
        assert_eq!(reg.attestations.len(), 1);

        state
            .set_quorum_policy(&key, QuorumPolicy::strict(3, 3))
            .expect("policy");
        assert!(decided(&state));

        // What is withdrawn later opens its height again.
        state
            .registry
            .slash(&key, addr(9), carried.evidence_digest, 1_000, addr(7))
            .expect("in the book");
        state.quorum.reopen(&key, carried.height);
        assert!(state.quorum.round_of(&key, carried.height).is_none());
    }

    #[test]
    fn a_refused_submission_does_not_fault_the_domain() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let spec = eth_spec();
        // An unbonded caller and a malformed payload: both are refusals about
        // the caller's input.
        let unbonded = quorum_evidence(&spec, addr(50));
        assert!(
            state
                .submit_evidence(&unbonded, Some(Box::new(StrictTestBls)))
                .is_err(),
            "an unbonded caller must be refused"
        );
        let mut malformed = quorum_evidence(&spec, addr(9));
        malformed.payload.truncate(1);
        assert!(
            state
                .submit_evidence(&malformed, Some(Box::new(StrictTestBls)))
                .is_err(),
            "a malformed payload must be refused"
        );
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(reg.record.attestations_refused, 2);
        assert_eq!(
            reg.record.state,
            crate::cross_domain::external::DomainState::Admitted,
            "a caller's bad input must not fault the domain"
        );
        // The poster (bonded) can still attest.
        let good = quorum_evidence(&spec, addr(9));
        state
            .submit_evidence(&good, Some(Box::new(StrictTestBls)))
            .expect("the domain must still serve");
    }

    #[test]
    fn the_same_evidence_cannot_be_slashed_twice() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let spec = eth_spec();
        let good = quorum_evidence(&spec, addr(9));
        let attestation = state
            .submit_evidence(&good, Some(Box::new(StrictTestBls)))
            .expect("the poster is bonded and the evidence is valid");
        let digest = attestation.evidence_digest;
        let value = 1_000_000;
        state
            .registry
            .slash(&key, addr(9), digest, value, addr(7))
            .expect("the first slash lands");
        let err = state
            .registry
            .slash(&key, addr(9), digest, value, addr(7))
            .unwrap_err();
        assert!(matches!(err, RegistryError::AlreadySlashed { .. }));
        let bond = state
            .registry
            .domain(&key)
            .expect("domain")
            .provers
            .get(&addr(9))
            .expect("bond");
        assert_eq!(bond.slashings.len(), 1);
    }

    #[test]
    fn readmit_is_the_exit_from_faulted_and_refuses_a_noop_for_a_healthy_domain() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        let report = state.entries.get(&key).expect("entry").admission.clone();
        let err = state
            .registry
            .readmit(&key, &report, "no change")
            .unwrap_err();
        assert!(matches!(err, RegistryError::AdmissionDigestMismatch { .. }));
        state
            .registry
            .mark_faulted(&key, "test dispute")
            .expect("domain exists");
        state
            .registry
            .readmit(&key, &report, "operator re-admission")
            .expect("a faulted domain must be re-admittable on the same digest");
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(
            reg.record.state,
            crate::cross_domain::external::DomainState::Admitted
        );
    }

    #[test]
    fn a_faulted_domain_takes_no_attestation() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        state
            .bond_prover(&key, addr(2), economics_bond())
            .expect("bond");
        state
            .registry
            .mark_faulted(&key, "test dispute")
            .expect("domain exists");
        let spec = eth_spec();
        let evidence = quorum_evidence(&spec, addr(2));
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert!(
            matches!(err, IntakeError::Registry(RegistryError::NotServing { .. })),
            "a faulted domain must refuse new evidence, got: {err:?}"
        );
        let reg = state.registry.domain(&key).expect("domain");
        assert_eq!(reg.record.attestations_accepted, 0);
    }

    #[test]
    fn a_domain_without_a_policy_keeps_the_single_submission_path() {
        let mut state = IntakeState::new();
        let key = register(&mut state);
        // No quorum policy installed. The unknown-prover refusal proves the
        // submission went down the single path into the registry's rules,
        // not into a round.
        let spec = eth_spec();
        let evidence = quorum_evidence(&spec, addr(50));
        let err = state
            .submit_evidence(&evidence, Some(Box::new(StrictTestBls)))
            .unwrap_err();
        assert!(matches!(
            err,
            IntakeError::Registry(RegistryError::UnknownProver(_))
        ));
        assert!(
            state
                .quorum
                .round_of(&key, evidence.declared_height)
                .is_none(),
            "no policy, no round"
        );
    }

    /// `EthereumSync` admission is
    /// closed until a sync committee is pinned - the old shape let the
    /// submitter name their own aggregate key.
    #[test]
    fn committee_less_ethereum_sync_is_refused_at_admission() {
        let mut state = IntakeState::new();
        let spec = AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            committee: None,
        };
        let golden = golden_for(&eth_spec());
        let versions = versions_for(&eth_spec());
        let economics = IntakeState::conservative_economics(1_000_000);
        let err = state
            .register_domain(
                RegistrationRequest {
                    spec,
                    policy: VerificationPolicy::strict(1_000),
                    economics,
                    versions,
                    bond_atoms: economics_bond(),
                    poster: addr(9),
                    golden,
                },
                Some(Box::new(StrictTestBls)),
            )
            .unwrap_err();
        assert!(matches!(err, IntakeError::CommitteeNotPinned), "got: {err}");

        // A caller-supplied committee that consensus/governance has not pinned
        // must also be refused so a registrant cannot certify its own finality.
        let attacker_spec = eth_spec();
        let attacker_golden = golden_for(&attacker_spec);
        let attacker_versions = versions_for(&attacker_spec);
        let attacker_economics = IntakeState::conservative_economics(1_000_000);
        let err = state
            .register_domain(
                RegistrationRequest {
                    spec: attacker_spec,
                    policy: VerificationPolicy::strict(1_000),
                    economics: attacker_economics,
                    versions: attacker_versions,
                    bond_atoms: economics_bond(),
                    poster: addr(9),
                    golden: attacker_golden,
                },
                Some(Box::new(StrictTestBls)),
            )
            .unwrap_err();
        assert!(matches!(err, IntakeError::CommitteeNotPinned), "got: {err}");
    }

    /// `EthereumSync` remains available on devnet for cryptographic integration
    /// tests, while public Testnet and Mainnet refuse the complete lifecycle.
    #[test]
    fn ethereum_sync_committee_is_closed_on_public_networks() {
        use crate::core::account::AccountState;
        use crate::core::chain_config::Network;
        use crate::cross_domain::external::ethereum::signing_root_v2;
        use crate::cross_domain::external::external_tx::{
            execute_external_domain_tx, ExternalDomainTx, ExternalDomainTxContext,
            ExternalDomainTxError,
        };
        use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};

        let mut state = AccountState::new();
        let poster = addr(9);
        let bond = u64::try_from(economics_bond()).unwrap();
        state.add_balance(&poster, bond.saturating_mul(4));

        let sk = Scalar::from(7u64);
        let pk_compressed = G1Affine::from(G1Projective::generator() * sk).to_compressed();
        let mut agg_pk = vec![0u8; 96];
        agg_pk[..48].copy_from_slice(&pk_compressed);

        let committee = crate::cross_domain::external::ethereum::PinnedCommittee {
            period: 0,
            aggregate_pubkey: agg_pk.clone(),
            next_committee_root: [0xbb; 32],
        };
        state
            .settlement
            .external_intake
            .pin_ethereum_committee("testnet", committee.clone());
        let spec = AdapterSpec::EthereumSync {
            network: "testnet".to_string(),
            committee: Some(committee.clone()),
        };
        let mut payload = crate::cross_domain::external::ethereum::build_deneb_update_payload(
            64,
            128,
            0,
            &committee,
            &[0u8; 96],
            &[0xff; 64],
            [0xcc; 32],
        );
        let update = crate::cross_domain::external::ethereum::parse_update(&payload).unwrap();
        let root = signing_root_v2(&update);
        let sig =
            G2Affine::from(G2Projective::from(crate::chain::finality::hash_to_g2(&root)) * sk);
        payload[layout::SIGNATURE].copy_from_slice(&sig.to_compressed());

        let adapter = spec.build(Some(IntakeState::production_bls()), None);
        let golden = RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: 2,
            network: "testnet".to_string(),
            payload,
            declared_height: 64,
            declared_root: [0xcc; 32],
            submitter: poster,
        };
        let req = RegistrationRequest {
            golden,
            versions: VersionPolicy::single(adapter.descriptor().id, 2, 0),
            economics: IntakeState::conservative_economics(1_000_000),
            policy: VerificationPolicy::strict(1_000),
            bond_atoms: economics_bond(),
            poster,
            spec,
        };
        let tx = ExternalDomainTx::Register(Box::new(req));

        let ctx_testnet = ExternalDomainTxContext {
            sender: poster,
            chain_id: Network::Testnet.chain_id().value(),
            fee: 10,
            bls: IntakeState::production_bls,
        };
        let before = state.calculate_state_root();
        let err = execute_external_domain_tx(&mut state, &ctx_testnet, &tx)
            .expect_err("EthereumSync must remain closed on public testnet");
        assert_eq!(err, ExternalDomainTxError::TestnetSyncCommitteeDisabled);
        assert_eq!(state.calculate_state_root(), before);
        assert!(state.settlement.external_intake.entries.is_empty());

        let ctx_devnet = ExternalDomainTxContext {
            sender: poster,
            chain_id: Network::Devnet.chain_id().value(),
            fee: 10,
            bls: IntakeState::production_bls,
        };
        execute_external_domain_tx(&mut state, &ctx_devnet, &tx)
            .expect("EthereumSync implementation must remain testable on devnet");
        assert_eq!(state.settlement.external_intake.entries.len(), 1);

        let ctx_mainnet = ExternalDomainTxContext {
            sender: poster,
            chain_id: Network::Mainnet.chain_id().value(),
            fee: 10,
            bls: IntakeState::production_bls,
        };
        let err = execute_external_domain_tx(&mut state, &ctx_mainnet, &tx)
            .expect_err("EthereumSync must stay closed on mainnet");
        assert_eq!(err, ExternalDomainTxError::MainnetDisabled);
    }

    #[test]
    fn tendermint_commit_intake_refuses_unpinned_or_wrong_valset_and_admits_pinned_anchor() {
        use crate::cross_domain::external::tendermint::{
            validator_address_of, validator_set_commitment, vote_sign_bytes,
            PinnedTendermintAnchor, TendermintCommitEvidence, TendermintSignature,
            TendermintValidator,
        };
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();
        let val_addr = validator_address_of(&pk);
        let validators = vec![TendermintValidator {
            address: val_addr,
            public_key: pk,
            voting_power: 100,
        }];
        let valset_hash = validator_set_commitment(&validators);
        let app_hash = [0x5au8; 32];
        let parts_hash = [0x3cu8; 32];
        let mut commit = TendermintCommitEvidence {
            chain_id: "noble-1".to_string(),
            height: 100,
            round: 0,
            block_hash: [0u8; 32],
            parts_total: 1,
            parts_hash,
            version_block: 11,
            last_block_hash: [0x11u8; 32],
            last_parts_total: 1,
            last_parts_hash: [0x22u8; 32],
            last_commit_hash: [0x33u8; 32],
            data_hash: [0x44u8; 32],
            validators_hash: valset_hash,
            next_validators_hash: valset_hash,
            consensus_hash: [0x55u8; 32],
            app_hash,
            last_results_hash: [0x66u8; 32],
            evidence_hash: [0x77u8; 32],
            proposer_address: val_addr,
            commit_time: 1_700_000_000,
            commit_time_nanos: 0,
            validators,
            signatures: Vec::new(),
        };
        // Seal the header first: the block id the validators sign is the
        // header's own hash, so it cannot be chosen before the header exists.
        commit.block_hash = commit.header_hash();
        let block_hash = commit.block_hash;
        let sign_bytes = vote_sign_bytes(
            "noble-1",
            100,
            0,
            &block_hash,
            1,
            &parts_hash,
            (1_700_000_000, 0),
        );
        let sig = sk.sign(&sign_bytes);
        commit.signatures = vec![TendermintSignature {
            address: val_addr,
            timestamp_seconds: 1_700_000_000,
            timestamp_nanos: 0,
            signature: sig.to_bytes().to_vec(),
        }];
        let payload = bincode::serialize(&commit).expect("encode commit");
        let mk_req = |validator_set_hash: Option<[u8; 32]>| {
            let spec = AdapterSpec::TendermintCommit {
                network: "noble-testnet".to_string(),
                chain_id: "noble-1".to_string(),
                validator_set_hash,
            };
            let id = spec.build(None, None).descriptor().id;
            RegistrationRequest {
                golden: RawConsensusEvidence {
                    adapter: id,
                    evidence_version: crate::cross_domain::external::tendermint::EVIDENCE_VERSION,
                    network: "noble-testnet".to_string(),
                    payload: payload.clone(),
                    declared_height: 100,
                    declared_root: app_hash,
                    submitter: addr(1),
                },
                versions: VersionPolicy::single(
                    id,
                    crate::cross_domain::external::tendermint::EVIDENCE_VERSION,
                    0,
                ),
                economics: IntakeState::conservative_economics(1_000_000),
                policy: VerificationPolicy::strict(1_700_000_010),
                bond_atoms: economics_bond(),
                poster: addr(1),
                spec,
            }
        };

        let mut intake = IntakeState::new();
        assert!(
            matches!(
                intake.register_domain(mk_req(Some(valset_hash)), None),
                Err(IntakeError::CommitteeNotPinned)
            ),
            "unpinned Tendermint network must be refused at intake"
        );
        intake.pinned_tendermint_anchors.insert(
            "noble-testnet".to_string(),
            PinnedTendermintAnchor {
                chain_id: "noble-1".to_string(),
                validator_set_hash: valset_hash,
            },
        );
        assert!(
            matches!(
                intake.register_domain(mk_req(None), None),
                Err(IntakeError::CommitteeNotPinned)
            ),
            "missing validator_set_hash must be refused even when network is pinned"
        );
        assert!(
            matches!(
                intake.register_domain(mk_req(Some([0x99u8; 32])), None),
                Err(IntakeError::CommitteeNotPinned)
            ),
            "mismatched validator_set_hash must be refused"
        );
        let key = intake
            .register_domain(mk_req(Some(valset_hash)), None)
            .expect("pinned Tendermint anchor must admit cleanly");
        assert!(intake.registry.domain(&key).is_some());
        assert_tendermint_anchor_rotation_doors();
    }

    /// The decision a spec needs is written from the spec alone, and the
    /// anchor it carries is the one registration then compares.
    #[test]
    fn a_spec_names_the_anchor_governance_has_to_pin() {
        for spec in variant_table::every_variant_unpinned() {
            let named = spec.governance_anchors();
            if matches!(spec, AdapterSpec::ZkVm { .. }) {
                assert_eq!(named, Ok(Vec::new()), "a program is its own anchor");
            } else {
                assert!(named.is_err(), "{}", variant_table::variant_name(&spec));
            }
        }
        for spec in variant_table::inline_pinned_family_specs() {
            let mut state = IntakeState::new();
            for anchor in spec.governance_anchors().expect("an anchor") {
                state.install_pinned_anchor(spec.network(), anchor);
            }
            assert_eq!(
                state.pinned_inline_specs.get(spec.network()).cloned(),
                spec.inline_spec_pin().and_then(Result::ok),
                "{}",
                variant_table::variant_name(&spec)
            );
        }
        let spec = a_bitcoin_spec();
        let mut state = IntakeState::new();
        for anchor in spec.governance_anchors().expect("an anchor") {
            state.install_pinned_anchor(spec.network(), anchor);
        }
        let AdapterSpec::BitcoinSpv { network, anchor } = &spec else {
            panic!("a bitcoin spec");
        };
        assert_eq!(state.pinned_bitcoin_anchors.get(network), anchor.as_ref());
    }

    fn a_bitcoin_spec() -> AdapterSpec {
        AdapterSpec::BitcoinSpv {
            network: "mainnet".into(),
            anchor: Some(PinnedBitcoinAnchor {
                height: 1,
                block_hash: [7; 32],
                bits: 0x1d00_ffff,
            }),
        }
    }

    #[test]
    fn a_governance_installed_anchor_is_what_registration_must_match() {
        // The door a vote reaches: `install_pinned_anchor` writes the same map
        // `register_domain` reads, so an anchor that arrived by vote admits a
        // matching registration and refuses a mismatched one. Before this
        // existed, only the tests could write the map and every anchored
        // adapter was closed on every chain.
        let mut intake = IntakeState::new();
        assert_eq!(
            intake.pinned_anchor(AnchorFamily::Tendermint, "noble-testnet"),
            None,
            "an untouched slot is empty, which is what `expected_previous: None` means"
        );
        let anchor = PinnedExternalAnchor::Tendermint(
            crate::cross_domain::external::tendermint::PinnedTendermintAnchor {
                chain_id: "noble-1".to_string(),
                validator_set_hash: [0x11; 32],
            },
        );
        intake.install_pinned_anchor("noble-testnet", anchor.clone());
        assert_eq!(
            intake.pinned_anchor(AnchorFamily::Tendermint, "noble-testnet"),
            Some(anchor.clone())
        );
        assert_eq!(
            intake.pinned_anchor_digest(AnchorFamily::Tendermint, "noble-testnet"),
            Ok(Some(anchor.digest().expect("digest")))
        );

        // A replacement changes the digest, which is the value a vote binds:
        // an expected_previous taken against the old anchor no longer matches.
        let replacement = PinnedExternalAnchor::Tendermint(
            crate::cross_domain::external::tendermint::PinnedTendermintAnchor {
                chain_id: "noble-1".to_string(),
                validator_set_hash: [0x22; 32],
            },
        );
        let before = intake
            .pinned_anchor_digest(AnchorFamily::Tendermint, "noble-testnet")
            .expect("digest");
        intake.install_pinned_anchor("noble-testnet", replacement.clone());
        let after = intake
            .pinned_anchor_digest(AnchorFamily::Tendermint, "noble-testnet")
            .expect("digest");
        assert_ne!(before, after);
        assert_eq!(after, Some(replacement.digest().expect("digest")));

        // Families do not collide: one network name denotes a different anchor
        // in each map, and the digest names the family.
        assert_eq!(
            intake.pinned_anchor(AnchorFamily::Bitcoin, "noble-testnet"),
            None
        );
        let bitcoin = PinnedExternalAnchor::Bitcoin(PinnedBitcoinAnchor {
            height: 800_000,
            block_hash: [0x33; 32],
            bits: 0x1d00_ffff,
        });
        intake.install_pinned_anchor("noble-testnet", bitcoin.clone());
        assert_ne!(
            intake
                .pinned_anchor_digest(AnchorFamily::Bitcoin, "noble-testnet")
                .expect("digest"),
            intake
                .pinned_anchor_digest(AnchorFamily::Tendermint, "noble-testnet")
                .expect("digest")
        );

        // And the anchors are inside the state root: two nodes that disagree
        // about one cannot agree about the digest.
        let mut other = IntakeState::new();
        other.install_pinned_anchor("noble-testnet", anchor);
        other.install_pinned_anchor("noble-testnet", bitcoin);
        assert_ne!(
            intake.state_digest().expect("digest"),
            other.state_digest().expect("digest")
        );
    }

    /// The committee, round-DAG, FFG, Mysticeti and `BitVM` anchor maps that
    /// `register_domain` reads each have a governance door: a vote's
    /// `PinnedExternalAnchor` installs into the map the registration checks,
    /// reads back under its own family, and a malformed pin is refused at
    /// proposal time and never overwrites an installed root.
    #[test]
    fn every_committee_anchor_map_has_a_governance_door() {
        use crate::cross_domain::external::bitvm_covenant::PinnedBitVmAnchor;
        use crate::cross_domain::external::casper_ffg::{FfgValidator, PinnedFfgCommittee};
        use crate::cross_domain::external::dag_bft::{DagBftValidator, PinnedDagCommittee};
        use crate::cross_domain::external::hotstuff::{HotStuffValidator, PinnedHotStuffCommittee};
        use crate::cross_domain::external::mysticeti_dag::{
            MysticetiMember, PinnedMysticetiCommittee,
        };

        let key = crate::crypto::primitives::KeyPair::from_seed(&[0x5A; 32])
            .expect("ed25519 key")
            .public_key_bytes();
        let anchors = [
            PinnedExternalAnchor::HotStuff(PinnedHotStuffCommittee {
                epoch: 7,
                members: vec![HotStuffValidator {
                    ed25519_pubkey: key,
                    voting_weight: 10,
                    pq_pubkey: Vec::new(),
                }],
            }),
            PinnedExternalAnchor::Dag(PinnedDagCommittee {
                epoch: 7,
                members: vec![DagBftValidator {
                    ed25519_pubkey: key,
                    voting_weight: 10,
                    pq_pubkey: Vec::new(),
                }],
            }),
            PinnedExternalAnchor::CasperFfg(
                PinnedFfgCommittee::new(
                    10,
                    vec![FfgValidator {
                        pubkey: key,
                        stake: 1_000,
                        pq_pubkey: Vec::new(),
                    }],
                )
                .expect("ffg committee"),
            ),
            PinnedExternalAnchor::Mysticeti(
                PinnedMysticetiCommittee::new(
                    3,
                    vec![MysticetiMember {
                        ed25519_pubkey: key,
                        voting_weight: 500,
                        pq_pubkey: Vec::new(),
                    }],
                )
                .expect("mysticeti committee"),
            ),
            PinnedExternalAnchor::BitVm(PinnedBitVmAnchor {
                height: 50,
                block_hash: [0x12; 32],
                bits: 0x207f_ffff,
                program_hash: [0x77; 32],
                min_pow_confirmations: 6,
                challenge_blocks: 4,
                operator_ed25519_pubkey: key,
                operator_pq_pubkey: Vec::new(),
            }),
        ];
        let expected_families = [
            AnchorFamily::HotStuff,
            AnchorFamily::Dag,
            AnchorFamily::CasperFfg,
            AnchorFamily::Mysticeti,
            AnchorFamily::BitVm,
        ];

        let mut intake = IntakeState::new();
        for (anchor, family) in anchors.iter().zip(expected_families) {
            assert_eq!(anchor.family(), family);
            anchor
                .validate()
                .unwrap_or_else(|e| panic!("{} pin must validate: {e}", family.as_str()));
            assert_eq!(intake.pinned_anchor(family, "net"), None);
            intake.install_pinned_anchor("net", anchor.clone());
            assert_eq!(intake.pinned_anchor(family, "net").as_ref(), Some(anchor));
            assert!(intake
                .pinned_anchor_digest(family, "net")
                .expect("digest")
                .is_some());
        }
        assert_eq!(intake.pinned_hotstuff_committees.len(), 1);
        assert_eq!(intake.pinned_dag_committees.len(), 1);
        assert_eq!(intake.pinned_casper_ffg_committees.len(), 1);
        assert_eq!(intake.pinned_mysticeti_committees.len(), 1);
        assert_eq!(intake.pinned_bitvm_anchors.len(), 1);

        // A zero-weight member is the shape of a committee, not one: refused
        // at proposal time, and the install door keeps the installed root.
        let PinnedExternalAnchor::HotStuff(mut bad_hotstuff) = anchors[0].clone() else {
            unreachable!()
        };
        bad_hotstuff.members[0].voting_weight = 0;
        let bad = PinnedExternalAnchor::HotStuff(bad_hotstuff);
        assert!(bad.validate().is_err());
        intake.install_pinned_anchor("net", bad);
        assert_eq!(
            intake.pinned_anchor(AnchorFamily::HotStuff, "net").as_ref(),
            Some(&anchors[0])
        );
        let PinnedExternalAnchor::Dag(mut bad_dag) = anchors[1].clone() else {
            unreachable!()
        };
        bad_dag.members.clear();
        assert!(PinnedExternalAnchor::Dag(bad_dag).validate().is_err());
        let PinnedExternalAnchor::BitVm(mut bad_bitvm) = anchors[4].clone() else {
            unreachable!()
        };
        bad_bitvm.block_hash = [0u8; 32];
        assert!(PinnedExternalAnchor::BitVm(bad_bitvm).validate().is_err());
    }

    /// The anchor a governance vote carries is persisted and signed through
    /// bincode: the five committee families were appended after the eight
    /// older ones, so their variant indices are 8..=12 in both enums.
    #[test]
    fn appended_anchor_families_keep_their_bincode_indices() {
        let families = [
            (AnchorFamily::Ethereum, 0u32),
            (AnchorFamily::HoneyBadger, 7),
            (AnchorFamily::HotStuff, 8),
            (AnchorFamily::Dag, 9),
            (AnchorFamily::CasperFfg, 10),
            (AnchorFamily::Mysticeti, 11),
            (AnchorFamily::BitVm, 12),
            (AnchorFamily::OuroborosEpoch, 13),
            (AnchorFamily::Grandpa, 14),
            (AnchorFamily::AvalancheSubnet, 15),
            (AnchorFamily::InlineSpec, 16),
        ];
        for (family, index) in families {
            let bytes = bincode::serialize(&family).expect("encode family");
            assert_eq!(
                bytes,
                index.to_le_bytes().to_vec(),
                "{} moved on the wire",
                family.as_str()
            );
        }
        let bitvm = PinnedExternalAnchor::BitVm(
            crate::cross_domain::external::bitvm_covenant::PinnedBitVmAnchor {
                height: 1,
                block_hash: [1; 32],
                bits: 0x207f_ffff,
                program_hash: [2; 32],
                min_pow_confirmations: 1,
                challenge_blocks: 1,
                operator_ed25519_pubkey: [3; 32],
                operator_pq_pubkey: Vec::new(),
            },
        );
        let bytes = bincode::serialize(&bitvm).expect("encode anchor");
        assert_eq!(bytes[..4], 12u32.to_le_bytes());

        assert_eq!(
            bincode::serialize(&AnchorFamily::OuroborosEpoch).expect("encode family"),
            13u32.to_le_bytes().to_vec(),
            "the Cardano epoch family is appended after BitVM"
        );
        let cardano = PinnedExternalAnchor::OuroborosEpoch(
            crate::cross_domain::external::ouroboros_mithril::EpochStake {
                epoch: 1,
                signers: Vec::new(),
            },
        );
        let bytes = bincode::serialize(&cardano).expect("encode anchor");
        assert_eq!(bytes[..4], 13u32.to_le_bytes());

        let grandpa = PinnedExternalAnchor::Grandpa(
            crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet {
                set_id: 1,
                authorities: Vec::new(),
                has_slashable_bond_escrow: false,
            },
        );
        let bytes = bincode::serialize(&grandpa).expect("encode anchor");
        assert_eq!(bytes[..4], 14u32.to_le_bytes(), "GRANDPA is appended last");
        assert!(grandpa.validate().is_err(), "an empty set is not an anchor");

        let avalanche = PinnedExternalAnchor::AvalancheSubnet(
            crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet {
                network_id: 1,
                subnet_id: [1; 32],
                blockchain_id: [2; 32],
                p_chain_height: 1,
                quorum_numerator: 2,
                quorum_denominator: 3,
                validators: vec![
                    crate::cross_domain::external::avalanche_warp::AvalancheSubnetValidator {
                        node_id: [3; 20],
                        bls_pubkey: vec![4; 96],
                        weight: 1,
                    },
                ],
            },
        );
        let bytes = bincode::serialize(&avalanche).expect("encode anchor");
        assert_eq!(
            bytes[..4],
            15u32.to_le_bytes(),
            "Avalanche is appended last"
        );
        assert!(
            avalanche.validate().is_err(),
            "a quorum of exactly two thirds is not an anchor"
        );
    }

    #[test]
    fn contradiction_arms_guard_cooldown_tombstones_false_claim_and_moves_digest() {
        use crate::cross_domain::external::intake_guard::{IntakeGuardError, BASE_COOLDOWN_BLOCKS};

        let mut state = IntakeState::new();
        state.on_block_committed(100);
        let key = register(&mut state);
        let admission = state.entries.get(&key).expect("entry").admission.clone();
        // Poster addr(9) is automatically bonded at registration time.
        let spec = eth_spec();
        let accepted = quorum_evidence(&spec, addr(9));
        state
            .submit_evidence(&accepted, Some(Box::new(StrictTestBls)))
            .expect("first attestation accepted");

        let digest_before = state.state_digest().expect("digest before slash");
        let mut conflicting = quorum_evidence(&spec, addr(77));
        crate::cross_domain::external::ethereum::set_deneb_state_root(
            &mut conflicting.payload,
            [0xDD; 32],
        );
        conflicting.declared_root = [0xDD; 32];

        let outcome = state
            .slash_on_contradiction(&conflicting, addr(77), Some(Box::new(StrictTestBls)))
            .expect("conflicting root slashes carrier");
        assert_eq!(outcome.slashed_prover, addr(9));
        assert_ne!(
            state.state_digest().expect("digest after slash"),
            digest_before,
            "guard cooldown and tombstone must fold into state_digest"
        );

        // Readmit domain while still inside the deterministic block cooldown ->
        // IntakeGuard blocks new submissions without any admin pause key.
        state
            .registry
            .readmit(&key, &admission, "committee rotated")
            .expect("readmit");
        state
            .bond_prover(&key, addr(12), economics_bond())
            .expect("bonds replacement prover");
        let during_cooldown = quorum_evidence(&spec, addr(12));
        assert!(matches!(
            state.submit_evidence(&during_cooldown, Some(Box::new(StrictTestBls))),
            Err(IntakeError::Guard(IntakeGuardError::CooldownActive { .. }))
        ));

        // Advance chain past BASE_COOLDOWN_BLOCKS -> cooldown opens automatically,
        // yet replaying the withdrawn false claim stays permanently tombstoned.
        state.on_block_committed(100 + BASE_COOLDOWN_BLOCKS);
        assert!(matches!(
            state.submit_evidence(&during_cooldown, Some(Box::new(StrictTestBls))),
            Err(IntakeError::Guard(
                IntakeGuardError::ContradictedClaimReplay { .. }
            ))
        ));

        // The truthful conflicting root at the same height is accepted cleanly.
        let mut truthful = quorum_evidence(&spec, addr(12));
        crate::cross_domain::external::ethereum::set_deneb_state_root(
            &mut truthful.payload,
            [0xDD; 32],
        );
        truthful.declared_root = [0xDD; 32];
        state
            .submit_evidence(&truthful, Some(Box::new(StrictTestBls)))
            .expect("honest replacement root settles once cooldown expires");
    }

    #[test]
    fn casper_and_mysticeti_register_settle_and_freeze_on_objective_faults() {
        use crate::cross_domain::external::casper_ffg::{
            encode_ffg_payload, FfgEquivocationProof, FfgValidator, FfgVote, PinnedFfgCommittee,
            CASPER_FFG_ADAPTER_NAME, FFG_EVIDENCE_VERSION,
        };
        use crate::cross_domain::external::mysticeti_dag::{
            encode_mysticeti_evidence, MysticetiAnchorCommitment, MysticetiEquivocationProof,
            MysticetiMember, MysticetiVertex, MysticetiWaveEvidence, PinnedMysticetiCommittee,
            MYSTICETI_DAG_ADAPTER_NAME, MYSTICETI_EVIDENCE_VERSION,
        };
        use crate::cross_domain::external::profile::DomainState;
        use crate::crypto::primitives::KeyPair;

        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let ed = KeyPair::from_seed(&[0x31; 32]).expect("ed");
        let pub_ed = ed.public_key_bytes();
        // The post-quantum co-signature profile is retired: no member pins a
        // key in it.
        let pub_pq: Vec<u8> = Vec::new();
        let mut non_slash_policy = VerificationPolicy::strict(0);
        non_slash_policy.require_slashable = false;

        let ffg_net = "eth-ffg-intake";
        let ffg_committee = PinnedFfgCommittee::new(
            10,
            vec![FfgValidator {
                pubkey: pub_ed,
                stake: 1_000,
                pq_pubkey: pub_pq.clone(),
            }],
        )
        .expect("ffg committee");
        intake.pin_casper_ffg_committee(ffg_net, ffg_committee.clone());
        let sign_ffg =
            |src_epoch: u64, src_root: [u8; 32], tgt_epoch: u64, tgt_root: [u8; 32]| -> FfgVote {
                let mut vote = FfgVote {
                    signer: pub_ed,
                    source_epoch: src_epoch,
                    source_root: src_root,
                    target_epoch: tgt_epoch,
                    target_root: tgt_root,
                    signature: Vec::new(),
                    pq_signature: Vec::new(),
                };
                let digest = vote.digest(ffg_net);
                vote.signature = ed.sign(&digest).to_vec();
                vote
            };
        let v1 = sign_ffg(8, [0x11; 32], 9, [0x21; 32]);
        let v2 = sign_ffg(9, [0x21; 32], 10, [0x31; 32]);
        let ffg_raw = RawConsensusEvidence {
            adapter: AdapterId::from_name(CASPER_FFG_ADAPTER_NAME),
            evidence_version: FFG_EVIDENCE_VERSION,
            network: ffg_net.to_string(),
            payload: encode_ffg_payload(
                9,
                [0x21; 32],
                [0x11; 32],
                10,
                [0x31; 32],
                std::slice::from_ref(&v1),
                std::slice::from_ref(&v2),
            ),
            declared_height: 9,
            declared_root: [0x21; 32],
            submitter: addr(1),
        };
        let ffg_spec = AdapterSpec::CasperFfg {
            network: ffg_net.to_string(),
            committee: Some(ffg_committee),
        };
        let ffg_key = intake
            .register_domain(
                RegistrationRequest {
                    spec: ffg_spec.clone(),
                    policy: non_slash_policy.clone(),
                    economics: IntakeState::conservative_economics(1_000),
                    versions: versions_for(&ffg_spec),
                    golden: ffg_raw.clone(),
                    bond_atoms: economics_bond(),
                    poster: addr(1),
                },
                None,
            )
            .expect("register casper");
        assert_eq!(
            intake
                .submit_evidence(&ffg_raw, None)
                .expect("submit")
                .height,
            // The source checkpoint is the one the two links finalise.
            9
        );
        // Both votes fall in the committee's own epochs (pinned for 10):
        // 7 -> 11 surrounds 9 -> 10.
        let outer_v = sign_ffg(7, [0x17; 32], 11, [0x98; 32]);
        let casper_proof = FfgEquivocationProof {
            vote_a: outer_v,
            vote_b: v2,
        };
        intake
            .adjudicate_casper_ffg_equivocation(&ffg_key, &casper_proof)
            .expect("casper surround slash");
        assert_eq!(
            intake.registry.domain(&ffg_key).expect("dom").record.state,
            DomainState::Faulted
        );
        assert!(matches!(
            intake.adjudicate_casper_ffg_equivocation(&ffg_key, &casper_proof),
            Err(IntakeError::Registry(RegistryError::NotServing { .. }))
        ));
        assert_eq!(
            intake
                .guard
                .record_of(&ffg_key)
                .expect("guard")
                .adverse_round_blocks
                .len(),
            1
        );

        let my_net = "sui-mysticeti-intake";
        let my_comm = PinnedMysticetiCommittee::new(
            3,
            vec![MysticetiMember {
                ed25519_pubkey: pub_ed,
                voting_weight: 500,
                pq_pubkey: pub_pq,
            }],
        )
        .expect("mysticeti committee");
        intake.pin_mysticeti_committee(my_net, my_comm.clone());
        let sign_my = |round: u64, payload_digest: [u8; 32], parents: Vec<[u8; 32]>| {
            let mut vtx = MysticetiVertex {
                author: pub_ed,
                epoch: 3,
                round,
                payload_digest,
                parents,
                ed25519_sig: Vec::new(),
                pq_sig: Vec::new(),
            };
            let digest = vtx.digest(my_net);
            vtx.ed25519_sig = ed.sign(&digest).to_vec();
            vtx
        };
        let commit = MysticetiAnchorCommitment {
            state_root: [0x41; 32],
            tx_root: [0x42; 32],
            event_root: [0x43; 32],
            block_hash: [0x44; 32],
            parent_anchor_digest: [0x40; 32],
        };
        let anchor_v = sign_my(10, commit.digest(), vec![commit.parent_anchor_digest]);
        let vote_v = sign_my(11, [0x51; 32], vec![anchor_v.digest(my_net)]);
        let dec_v = sign_my(12, [0x61; 32], vec![vote_v.digest(my_net)]);
        let my_raw = RawConsensusEvidence {
            adapter: AdapterId::from_name(MYSTICETI_DAG_ADAPTER_NAME),
            evidence_version: MYSTICETI_EVIDENCE_VERSION,
            network: my_net.to_string(),
            payload: encode_mysticeti_evidence(&MysticetiWaveEvidence {
                commitment: commit.clone(),
                anchor: anchor_v.clone(),
                voting_vertices: vec![vote_v],
                decision_vertices: vec![dec_v],
            }),
            declared_height: 10,
            declared_root: commit.state_root,
            submitter: addr(2),
        };
        let first_wave = my_raw.clone();
        let my_spec = AdapterSpec::MysticetiDag {
            network: my_net.to_string(),
            committee: Some(my_comm),
        };
        let my_key = intake
            .register_domain(
                RegistrationRequest {
                    spec: my_spec.clone(),
                    policy: non_slash_policy,
                    economics: IntakeState::conservative_economics(1_000),
                    versions: versions_for(&my_spec),
                    golden: my_raw,
                    bond_atoms: economics_bond(),
                    poster: addr(2),
                },
                None,
            )
            .expect("register mysticeti");
        // The next anchor descends from this one. That is no refutation of it:
        // whoever shows the honest successor must not take the carrier's bond.
        intake
            .submit_evidence(&first_wave, None)
            .expect("first wave settles");
        let next = MysticetiAnchorCommitment {
            state_root: [0x71; 32],
            tx_root: [0x72; 32],
            event_root: [0x73; 32],
            block_hash: [0x74; 32],
            parent_anchor_digest: anchor_v.digest(my_net),
        };
        let next_anchor = sign_my(11, next.digest(), vec![next.parent_anchor_digest]);
        let next_vote = sign_my(12, [0x81; 32], vec![next_anchor.digest(my_net)]);
        let next_decision = sign_my(13, [0x91; 32], vec![next_vote.digest(my_net)]);
        let successor = RawConsensusEvidence {
            payload: encode_mysticeti_evidence(&MysticetiWaveEvidence {
                commitment: next.clone(),
                anchor: next_anchor,
                voting_vertices: vec![next_vote],
                decision_vertices: vec![next_decision],
            }),
            declared_height: 11,
            declared_root: next.state_root,
            submitter: addr(3),
            ..first_wave
        };
        assert!(matches!(
            intake.adjudicate_ancestry(&successor, addr(3), None),
            Err(IntakeError::InvalidContradiction { ref reason }) if reason.contains("descends")
        ));
        let fork_v = sign_my(10, [0xEE; 32], vec![commit.parent_anchor_digest]);
        let my_proof = MysticetiEquivocationProof {
            vertex_a: anchor_v,
            vertex_b: fork_v,
        };
        intake
            .adjudicate_mysticeti_equivocation(&my_key, &my_proof)
            .expect("mysticeti equivocation");
        assert_eq!(
            intake.registry.domain(&my_key).expect("dom").record.state,
            DomainState::Faulted
        );
        assert!(matches!(
            intake.adjudicate_mysticeti_equivocation(&my_key, &my_proof),
            Err(IntakeError::Registry(RegistryError::NotServing { .. }))
        ));
        assert_eq!(
            intake
                .guard
                .record_of(&my_key)
                .expect("guard")
                .adverse_round_blocks
                .len(),
            1
        );
    }

    #[test]
    fn bitvm_covenant_registers_and_freezes_on_disprove_script_fraud() {
        use crate::cross_domain::external::bitvm_covenant::{
            encode_bitvm_evidence, evaluate_chunk_transition, expand_compact_bits,
            hash_trace_merkle_node, BitVmCovenantEvidence, BitVmPegClaim, DisproveScriptProof,
            MerkleStep, PinnedBitVmAnchor, TraceChunkStep, BITVM_COVENANT_ADAPTER_NAME,
            BITVM_EVIDENCE_VERSION, POW_HEADER_LEN,
        };
        use crate::cross_domain::external::profile::DomainState;
        use crate::crypto::primitives::KeyPair;

        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let op_ed = KeyPair::from_seed(&[0x32; 32]).expect("ed");
        let pub_ed = op_ed.public_key_bytes();
        let pub_pq: Vec<u8> = Vec::new();
        let mut non_slash_policy = VerificationPolicy::strict(0);
        non_slash_policy.require_slashable = false;

        let bv_net = "btc-bitvm2-intake";
        let bits = 0x207f_ffffu32;
        let prog = [0x77; 32];
        let bv_anchor = PinnedBitVmAnchor {
            height: 50,
            block_hash: [0x12; 32],
            bits,
            program_hash: prog,
            min_pow_confirmations: 6,
            challenge_blocks: 4,
            operator_ed25519_pubkey: pub_ed,
            operator_pq_pubkey: pub_pq,
        };
        intake.pin_bitvm_anchor(bv_net, bv_anchor.clone());
        let pre = [0x81; 32];
        let wit = [0x82; 32];
        let post = evaluate_chunk_transition(&prog, 0, &pre, 3, &wit);
        let chunk = TraceChunkStep {
            chunk_index: 0,
            pre_state: pre,
            claimed_post_state: post,
            step_opcode: 3,
            step_witness: wit,
        };
        let sib = [0x83; 32];
        let trace_root = hash_trace_merkle_node(&chunk.leaf_digest(), &sib);
        let mut claim = BitVmPegClaim {
            state_root: post,
            tx_root: [0x84; 32],
            event_root: [0x85; 32],
            program_hash: prog,
            trace_merkle_root: trace_root,
            trace_chunk_count: 2,
            claim_pow_height: 51,
            operator_ed25519_sig: Vec::new(),
            operator_pq_sig: Vec::new(),
        };
        let claim_digest = claim.signing_digest(bv_net);
        claim.operator_ed25519_sig = op_ed.sign(&claim_digest).to_vec();
        let txid =
            crate::cross_domain::external::bitcoin_spv::sha256d(&claim.covenant_tx_bytes(bv_net));
        let target = expand_compact_bits(bits).expect("target");
        let mine = |prev: [u8; 32], mr: [u8; 32], ts: u32| -> [u8; POW_HEADER_LEN] {
            for nonce in 0u32..50_000 {
                let mut hdr = [0u8; POW_HEADER_LEN];
                let (ver_slot, rem1) = hdr.split_at_mut(4);
                ver_slot.copy_from_slice(&0x2000_0000u32.to_le_bytes());
                let (prev_slot, rem2) = rem1.split_at_mut(32);
                prev_slot.copy_from_slice(&prev);
                let (mr_slot, rem3) = rem2.split_at_mut(32);
                mr_slot.copy_from_slice(&mr);
                let (time_slot, rem4) = rem3.split_at_mut(4);
                time_slot.copy_from_slice(&ts.to_le_bytes());
                let (bits_slot, nonce_slot) = rem4.split_at_mut(4);
                bits_slot.copy_from_slice(&bits.to_le_bytes());
                nonce_slot.copy_from_slice(&nonce.to_le_bytes());
                let mut be = crate::cross_domain::external::bitcoin_spv::sha256d(&hdr);
                be.reverse();
                if be <= target {
                    return hdr;
                }
            }
            panic!("mine failed");
        };
        let mut headers = Vec::new();
        let mut prev = bv_anchor.block_hash;
        for idx in 0u32..6 {
            let offset = u8::try_from(idx).unwrap_or(0);
            let mr = if idx == 0 {
                txid
            } else {
                [0x90u8.saturating_add(offset); 32]
            };
            let hdr = mine(prev, mr, 1_700_000_000 + idx * 600);
            prev = crate::cross_domain::external::bitcoin_spv::sha256d(&hdr);
            headers.push(hdr);
        }
        let bv_raw = RawConsensusEvidence {
            adapter: AdapterId::from_name(BITVM_COVENANT_ADAPTER_NAME),
            evidence_version: BITVM_EVIDENCE_VERSION,
            network: bv_net.to_string(),
            payload: encode_bitvm_evidence(&BitVmCovenantEvidence {
                headers,
                claim_header_index: 0,
                spv_merkle_proof: Vec::new(),
                claim: claim.clone(),
            }),
            declared_height: 51,
            declared_root: post,
            submitter: addr(3),
        };
        let bv_spec = AdapterSpec::BitVmCovenant {
            network: bv_net.to_string(),
            anchor: Some(bv_anchor),
        };
        let bv_key = intake
            .register_domain(
                RegistrationRequest {
                    spec: bv_spec.clone(),
                    policy: non_slash_policy,
                    economics: IntakeState::conservative_economics(1_000),
                    versions: versions_for(&bv_spec),
                    golden: bv_raw,
                    bond_atoms: economics_bond(),
                    poster: addr(3),
                },
                None,
            )
            .expect("register bitvm");
        let bad_chunk = TraceChunkStep {
            claimed_post_state: [0xFE; 32],
            ..chunk
        };
        let bad_root = hash_trace_merkle_node(&bad_chunk.leaf_digest(), &sib);
        let mut bad_claim = BitVmPegClaim {
            state_root: [0xFE; 32],
            trace_merkle_root: bad_root,
            ..claim
        };
        let bad_digest = bad_claim.signing_digest(bv_net);
        bad_claim.operator_ed25519_sig = op_ed.sign(&bad_digest).to_vec();
        let disprove_proof = DisproveScriptProof {
            claim: bad_claim,
            disputed_chunk: bad_chunk,
            trace_merkle_proof: vec![MerkleStep {
                sibling: sib,
                sibling_is_left: false,
            }],
        };
        intake
            .adjudicate_bitvm_disprove(&bv_key, &disprove_proof)
            .expect("bitvm disprove");
        assert_eq!(
            intake.registry.domain(&bv_key).expect("dom").record.state,
            DomainState::Faulted
        );
        assert!(matches!(
            intake.adjudicate_bitvm_disprove(&bv_key, &disprove_proof),
            Err(IntakeError::Registry(RegistryError::NotServing { .. }))
        ));
        assert_eq!(
            intake
                .guard
                .record_of(&bv_key)
                .expect("guard")
                .adverse_round_blocks
                .len(),
            1
        );
        a_work_challenge_must_carry_strictly_more_difficulty_than_the_accepted_attestation();
    }

    /// A domain that refuses old evidence keeps moving: a new height is never
    /// "from the future", because the domain's own finality is the only clock
    /// it has. Evidence older than `max_age` is still refused.
    #[test]
    fn a_domain_with_a_freshness_rule_accepts_its_next_height() {
        use crate::cross_domain::external::hotstuff::{
            hotstuff_evidence_at_height, hotstuff_fault_test_fixture,
        };
        use crate::cross_domain::external::spec::AdapterError;

        let net = "aptos-hotstuff-fresh";
        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let (committee, keys, golden) = hotstuff_fault_test_fixture(net, 7, addr(1));
        intake.pin_hotstuff_committee(net, committee.clone());
        let spec = AdapterSpec::HotStuffQc {
            network: net.to_string(),
            committee: Some(committee),
        };
        let mut policy = VerificationPolicy::strict(1_000);
        policy.max_age = 10;
        intake
            .register_domain(
                RegistrationRequest {
                    spec: spec.clone(),
                    policy,
                    economics: IntakeState::conservative_economics(1_000),
                    versions: versions_for(&spec),
                    golden,
                    bond_atoms: economics_bond(),
                    poster: addr(1),
                },
                None,
            )
            .expect("register hotstuff");
        for height in [1_001, 1_040] {
            let accepted = intake
                .submit_evidence(
                    &hotstuff_evidence_at_height(net, 7, &keys, height, addr(1)),
                    None,
                )
                .expect("the next height is accepted");
            assert_eq!(accepted.height, height);
        }
        let late = intake
            .submit_evidence(
                &hotstuff_evidence_at_height(net, 7, &keys, 1_020, addr(1)),
                None,
            )
            .expect_err("twenty heights behind the tip is stale");
        assert!(
            matches!(
                late,
                IntakeError::Registry(RegistryError::Adapter(AdapterError::Stale {
                    age: 20,
                    max_age: 10
                }))
            ),
            "unexpected refusal: {late:?}"
        );
    }

    #[test]
    fn hotstuff_equivocation_freezes_domain_and_rejects_faulted_replay() {
        use crate::cross_domain::external::hotstuff::{
            hotstuff_fault_test_fixture, sign_hotstuff_equivocation_proof,
        };
        use crate::cross_domain::external::profile::DomainState;

        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let net = "aptos-hotstuff-intake";
        let (committee, keys, golden) = hotstuff_fault_test_fixture(net, 7, addr(1));
        intake.pin_hotstuff_committee(net, committee.clone());

        let mut policy = VerificationPolicy::strict(0);
        policy.require_slashable = false;
        let spec = AdapterSpec::HotStuffQc {
            network: net.to_string(),
            committee: Some(committee),
        };
        let hs_key = intake
            .register_domain(
                RegistrationRequest {
                    spec: spec.clone(),
                    policy,
                    economics: IntakeState::conservative_economics(1_000),
                    versions: versions_for(&spec),
                    golden,
                    bond_atoms: economics_bond(),
                    poster: addr(1),
                },
                None,
            )
            .expect("register hotstuff");

        let Some(culprit_ed) = keys.get(1) else {
            panic!("missing validator fixture");
        };
        let mut proof =
            sign_hotstuff_equivocation_proof(net, 7, 45, [0xA1; 32], [0xB2; 32], culprit_ed);
        // A vote whose signature was tampered with is rejected without
        // faulting the domain or adding adverse rounds.
        let saved_sig = proof.vote_b.ed25519_sig.clone();
        proof.vote_b.ed25519_sig[0] ^= 0x01;
        assert!(intake
            .adjudicate_hotstuff_equivocation(&hs_key, &proof)
            .is_err());
        assert_eq!(
            intake.registry.domain(&hs_key).expect("dom").record.state,
            DomainState::Admitted
        );
        assert!(intake
            .guard
            .record_of(&hs_key)
            .is_none_or(|g| g.adverse_round_blocks.is_empty()));

        proof.vote_b.ed25519_sig = saved_sig;
        let (reported_signer, weight) = intake
            .adjudicate_hotstuff_equivocation(&hs_key, &proof)
            .expect("hotstuff equivocation");
        assert_eq!(reported_signer, culprit_ed.public_key_bytes());
        assert_eq!(weight, 100);
        assert_eq!(
            intake.registry.domain(&hs_key).expect("dom").record.state,
            DomainState::Faulted
        );
        assert_eq!(
            intake
                .guard
                .record_of(&hs_key)
                .expect("guard")
                .adverse_round_blocks
                .len(),
            1
        );

        // Replaying on an already-Faulted domain must fail closed with NotServing.
        assert!(matches!(
            intake.adjudicate_hotstuff_equivocation(&hs_key, &proof),
            Err(IntakeError::Registry(RegistryError::NotServing { .. }))
        ));
        assert_eq!(
            intake
                .guard
                .record_of(&hs_key)
                .expect("guard")
                .adverse_round_blocks
                .len(),
            1
        );
    }

    fn a_work_challenge_must_carry_strictly_more_difficulty_than_the_accepted_attestation() {
        let work = |difficulty_bits| SecurityBacking::Work { difficulty_bits };
        assert!(out_works(10, &work(11)));
        assert!(!out_works(10, &work(10)), "a tie slashes nobody");
        assert!(!out_works(10, &work(9)));
        assert!(
            !out_works(10, &SecurityBacking::Authority { count: 7 }),
            "a proof with no work behind it cannot out-work work"
        );
        assert!(!out_works(10, &SecurityBacking::None));
    }

    fn sign_tendermint_rotation_commit(
        chain_id: &str,
        height: u64,
        commit_time: u64,
        app_hash: [u8; 32],
        next_validators_hash: [u8; 32],
        keys: &[(&ed25519_dalek::SigningKey, u64)],
        signer_indices: &[usize],
    ) -> (
        Vec<crate::cross_domain::external::tendermint::TendermintValidator>,
        crate::cross_domain::external::tendermint::TendermintCommitEvidence,
    ) {
        use crate::cross_domain::external::tendermint::{
            validator_address_of, validator_set_commitment, vote_sign_bytes,
            TendermintCommitEvidence, TendermintSignature, TendermintValidator,
        };
        use ed25519_dalek::Signer;

        let validators: Vec<TendermintValidator> = keys
            .iter()
            .map(|(sk, power)| {
                let pk: [u8; 32] = sk.verifying_key().to_bytes();
                TendermintValidator {
                    address: validator_address_of(&pk),
                    public_key: pk,
                    voting_power: *power,
                }
            })
            .collect();
        let validators_hash = validator_set_commitment(&validators);
        let proposer_address = validators.first().map_or([0u8; 20], |v| v.address);
        let parts_hash = [0x3cu8; 32];
        let mut commit = TendermintCommitEvidence {
            chain_id: chain_id.to_string(),
            height,
            round: 0,
            block_hash: [0u8; 32],
            parts_total: 1,
            parts_hash,
            version_block: 11,
            last_block_hash: [0x11u8; 32],
            last_parts_total: 1,
            last_parts_hash: [0x22u8; 32],
            last_commit_hash: [0x33u8; 32],
            data_hash: [0x44u8; 32],
            validators_hash,
            next_validators_hash,
            consensus_hash: [0x66u8; 32],
            app_hash,
            last_results_hash: [0x88u8; 32],
            evidence_hash: [0xaau8; 32],
            proposer_address,
            commit_time,
            commit_time_nanos: 0,
            validators: validators.clone(),
            signatures: Vec::new(),
        };
        commit.block_hash = commit.header_hash();
        let ts_i64 = i64::try_from(commit_time).expect("timestamp fits i64");
        commit.signatures = signer_indices
            .iter()
            .map(|&idx| {
                let (sk, _) = keys.get(idx).copied().expect("signer index");
                let pk: [u8; 32] = sk.verifying_key().to_bytes();
                let sign_bytes = vote_sign_bytes(
                    chain_id,
                    height,
                    0,
                    &commit.block_hash,
                    1,
                    &parts_hash,
                    (ts_i64, 0),
                );
                TendermintSignature {
                    address: validator_address_of(&pk),
                    timestamp_seconds: ts_i64,
                    timestamp_nanos: 0,
                    signature: sk.sign(&sign_bytes).to_bytes().to_vec(),
                }
            })
            .collect();
        (validators, commit)
    }

    fn assert_tendermint_anchor_rotation_doors() {
        use crate::cross_domain::external::spec::AdapterError;
        use crate::cross_domain::external::tendermint::{
            validator_set_commitment, PinnedTendermintAnchor,
        };
        use ed25519_dalek::SigningKey;

        let all_sks: Vec<SigningKey> = (1u8..=6)
            .map(|b| SigningKey::from_bytes(&[b; 32]))
            .collect();
        let honest_refs: Vec<(&SigningKey, u64)> =
            all_sks.iter().take(4).map(|sk| (sk, 100u64)).collect();
        let rotated_refs: Vec<(&SigningKey, u64)> = all_sks
            .iter()
            .skip(2)
            .take(4)
            .map(|sk| (sk, 100u64))
            .collect();
        let attacker_sks: Vec<SigningKey> = (0xA1u8..=0xA4)
            .map(|b| SigningKey::from_bytes(&[b; 32]))
            .collect();
        let attacker_refs: Vec<(&SigningKey, u64)> =
            attacker_sks.iter().map(|sk| (sk, 100u64)).collect();

        let (honest_vals, anchor_h100) = sign_tendermint_rotation_commit(
            "noble-1",
            100,
            1_700_000_000,
            [0x5au8; 32],
            [0u8; 32],
            &honest_refs,
            &[0, 1, 2],
        );
        let honest_hash = validator_set_commitment(&honest_vals);
        let (attacker_vals, attacker_h101) = sign_tendermint_rotation_commit(
            "noble-1",
            101,
            1_700_000_010,
            [0xEEu8; 32],
            [0u8; 32],
            &attacker_refs,
            &[0, 1, 2, 3],
        );
        let attacker_hash = validator_set_commitment(&attacker_vals);

        let mut intake = IntakeState::new();
        intake.pin_tendermint_anchor(
            "noble-testnet",
            PinnedTendermintAnchor {
                chain_id: "noble-1".to_string(),
                validator_set_hash: honest_hash,
            },
        );

        // 1. Tampering `next_validators_hash` on a genuine anchor commit without
        //    honest quorum signatures over the rewritten header must fail closed.
        let mut tampered_anchor = anchor_h100.clone();
        tampered_anchor.next_validators_hash = attacker_hash;
        tampered_anchor.block_hash = tampered_anchor.header_hash();
        assert!(matches!(
            intake.rotate_tendermint_anchor(
                "noble-testnet",
                &tampered_anchor,
                &attacker_h101,
                None,
                86_400,
                1_700_000_020,
            ),
            Err(IntakeError::Registry(RegistryError::Adapter(
                AdapterError::Crypto { .. }
            )))
        ));
        // Supplying an attacker-signed anchor commit directly fails the pin check.
        assert!(matches!(
            intake.rotate_tendermint_anchor(
                "noble-testnet",
                &attacker_h101,
                &attacker_h101,
                None,
                86_400,
                1_700_000_020,
            ),
            Err(IntakeError::CommitteeNotPinned)
        ));

        // 2. The bisection door reads the same signed commit.
        assert!(matches!(
            intake.rotate_tendermint_anchor_bisection(
                "noble-testnet",
                &tampered_anchor,
                std::slice::from_ref(&attacker_h101),
                86_400,
                1_700_000_020,
            ),
            Err(IntakeError::Registry(RegistryError::Adapter(
                AdapterError::Crypto { .. }
            )))
        ));

        // 3. Trusting-period bounds: 0, > MAX_TENDERMINT_TRUSTING_PERIOD_SECS,
        //    `u64::MAX`, and expired anchor commits must all fail closed.
        let (rotated_vals, rot_h120) = sign_tendermint_rotation_commit(
            "noble-1",
            120,
            1_700_000_100,
            [0x6bu8; 32],
            [0u8; 32],
            &rotated_refs,
            &[0, 1, 2],
        );
        assert_eq!(
            rot_h120.validators_hash,
            validator_set_commitment(&rotated_vals)
        );
        for bad_period in [
            0u64,
            IntakeState::MAX_TENDERMINT_TRUSTING_PERIOD_SECS + 1,
            u64::MAX,
        ] {
            assert!(matches!(
                intake.rotate_tendermint_anchor(
                    "noble-testnet",
                    &anchor_h100,
                    &rot_h120,
                    None,
                    bad_period,
                    1_700_000_105,
                ),
                Err(IntakeError::Registry(RegistryError::Adapter(
                    AdapterError::ConsensusRule { .. }
                )))
            ));
        }
        assert!(matches!(
            intake.rotate_tendermint_anchor(
                "noble-testnet",
                &anchor_h100,
                &rot_h120,
                None,
                86_400,
                1_700_086_400,
            ),
            Err(IntakeError::Registry(RegistryError::Adapter(
                AdapterError::Stale { .. }
            )))
        ));
        assert_eq!(
            intake
                .pinned_tendermint_anchors
                .get("noble-testnet")
                .map(|p| p.validator_set_hash),
            Some(honest_hash)
        );

        // 4. Register a live `TendermintCommit` domain and verify rollback refusal + sync.
        assert_tendermint_domain_rotation_sync(
            &mut intake,
            &honest_refs,
            &rotated_refs,
            &anchor_h100,
            &rot_h120,
        );
    }

    fn assert_tendermint_domain_rotation_sync(
        intake: &mut IntakeState,
        honest_refs: &[(&ed25519_dalek::SigningKey, u64)],
        rotated_refs: &[(&ed25519_dalek::SigningKey, u64)],
        anchor_h100: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
        rot_h120: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
    ) {
        use crate::cross_domain::external::spec::AdapterError;
        use crate::cross_domain::external::tendermint::EVIDENCE_VERSION;

        let honest_hash = anchor_h100.validators_hash;
        let rotated_hash = rot_h120.validators_hash;
        let spec = AdapterSpec::TendermintCommit {
            network: "noble-testnet".to_string(),
            chain_id: "noble-1".to_string(),
            validator_set_hash: Some(honest_hash),
        };
        let adapter_id = spec.build(None, None).descriptor().id;
        let mk_raw = |c: &crate::cross_domain::external::tendermint::TendermintCommitEvidence| {
            RawConsensusEvidence {
                adapter: adapter_id,
                evidence_version: EVIDENCE_VERSION,
                network: "noble-testnet".to_string(),
                declared_height: c.height,
                declared_root: c.app_hash,
                payload: bincode::serialize(c).expect("encode commit"),
                submitter: addr(1),
            }
        };
        let mut policy = VerificationPolicy::strict(1_700_000_000);
        policy.max_age = 3_600;
        let key = intake
            .register_domain(
                RegistrationRequest {
                    spec: spec.clone(),
                    policy,
                    economics: IntakeState::conservative_economics(1_000_000),
                    versions: versions_for(&spec),
                    golden: mk_raw(anchor_h100),
                    bond_atoms: economics_bond(),
                    poster: addr(1),
                },
                None,
            )
            .expect("register domain");

        let (_, tip_h110) = sign_tendermint_rotation_commit(
            "noble-1",
            110,
            1_700_000_050,
            [0x61u8; 32],
            [0u8; 32],
            honest_refs,
            &[0, 1, 2],
        );
        intake
            .submit_evidence(&mk_raw(&tip_h110), None)
            .expect("accept finalized height 110");

        let (_, stale_rot_h105) = sign_tendermint_rotation_commit(
            "noble-1",
            105,
            1_700_000_060,
            [0x62u8; 32],
            [0u8; 32],
            rotated_refs,
            &[0, 1, 2],
        );
        assert!(matches!(
            intake.rotate_tendermint_anchor(
                "noble-testnet",
                anchor_h100,
                &stale_rot_h105,
                None,
                86_400,
                1_700_000_070,
            ),
            Err(IntakeError::Registry(RegistryError::Adapter(
                AdapterError::ConsensusRule { .. }
            )))
        ));

        let skip = intake
            .rotate_tendermint_anchor(
                "noble-testnet",
                &tip_h110,
                rot_h120,
                None,
                86_400,
                1_700_000_105,
            )
            .expect("valid two-phase rotation to height 120");
        assert_eq!(skip.validator_set_hash, rotated_hash);
        assert_eq!(
            intake
                .pinned_tendermint_anchors
                .get("noble-testnet")
                .map(|p| p.validator_set_hash),
            Some(rotated_hash)
        );

        let (_, retired_h121) = sign_tendermint_rotation_commit(
            "noble-1",
            121,
            1_700_000_110,
            [0x71u8; 32],
            [0u8; 32],
            honest_refs,
            &[0, 1, 2],
        );
        assert!(intake
            .submit_evidence(&mk_raw(&retired_h121), None)
            .is_err());

        let (_, post_rot_h121) = sign_tendermint_rotation_commit(
            "noble-1",
            121,
            1_700_000_110,
            [0x72u8; 32],
            [0u8; 32],
            rotated_refs,
            &[0, 1, 2],
        );
        let attested = intake
            .submit_evidence(&mk_raw(&post_rot_h121), None)
            .expect("rotated validator set commit must be accepted");
        assert_eq!(attested.height, 121);

        intake
            .registry
            .mark_faulted(&key, "rotation readmit probe")
            .expect("fault domain");
        let stored_entry = intake.entries.get(&key).expect("stored entry").clone();
        let rebuilt = stored_entry
            .spec
            .build(None, Some(stored_entry.golden.clone()));
        let (re_adm, _) =
            crate::cross_domain::external::admit_observed(rebuilt.as_ref(), &stored_entry.policy);
        intake
            .registry
            .readmit(&key, &re_adm, "post-rotation readmission")
            .expect("readmission must succeed with rotated golden evidence");
    }

    /// A refusal that only counts its failures cannot be diagnosed from a
    /// log line; the error must name the probes that did not pass.
    #[test]
    fn a_refused_admission_names_its_failing_probes() {
        use crate::cross_domain::external::selftest::{AdmissionReport, ProbeOutcome, RefusalKind};

        let report = AdmissionReport {
            adapter_version: 1,
            evidence_version: 1,
            golden_verified: true,
            probes: vec![
                (
                    String::from("header-flip"),
                    ProbeOutcome::Refused {
                        kind: RefusalKind::ConsensusRule,
                    },
                ),
                (String::from("signature-strip"), ProbeOutcome::Accepted),
            ],
            probe_commitment: [0u8; 32],
            admitted: false,
        };
        assert_eq!(
            report.failing_probe_names(),
            vec![String::from("signature-strip")]
        );

        let err = IntakeError::AdmissionRefused {
            golden_refusal: None,
            passed: report.passed(),
            total: report.total(),
            failing: report.failing_probe_names(),
        };
        let shown = err.to_string();
        assert!(
            shown.contains("signature-strip"),
            "refusal must name the failing probe: {shown}"
        );
        assert!(
            !shown.contains("header-flip"),
            "a passing probe must not be blamed: {shown}"
        );
    }

    /// The Babylon registration under the fixture pin, with the policy and
    /// economics every Babylon test in this module shares.
    fn babylon_request(
        pinned: Option<crate::cross_domain::external::babylon_eots::PinnedBabylonEots>,
        economics: DomainEconomics,
        poster: Address,
    ) -> RegistrationRequest {
        use crate::cross_domain::external::babylon_eots::test_support;
        let spec = AdapterSpec::BabylonEots {
            network: test_support::NETWORK.to_string(),
            pinned,
        };
        let mut policy = VerificationPolicy::strict(0);
        policy.require_slashable = false;
        let golden = test_support::golden_evidence();
        RegistrationRequest {
            versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
            spec,
            policy,
            economics,
            bond_atoms: economics.required_bond_atoms(),
            poster,
            golden,
        }
    }

    /// `admit_spec` is the registration's own admission test: the Babylon
    /// and Cardano fixtures the registration tests admit are admitted, and
    /// a golden sample of another family is refused by the same spec.
    #[test]
    fn admit_spec_runs_the_registration_admission_for_any_family() {
        let babylon = babylon_request(
            Some(crate::cross_domain::external::babylon_eots::test_support::pinned()),
            IntakeState::conservative_economics(1_000),
            addr(9),
        );
        let report = admit_spec(&babylon.spec, babylon.golden.clone(), &babylon.policy);
        assert!(report.admitted, "{report:?}");
        assert!(report.golden_verified);

        let cardano = {
            use crate::cross_domain::external::ouroboros_mithril::tests::{
                stake_distribution, CHAIN_ID, EPOCH,
            };
            cardano_request(
                crate::cross_domain::external::ouroboros_mithril::PinnedPraosEpochs {
                    chain_id: CHAIN_ID,
                    epochs: vec![stake_distribution(EPOCH)],
                },
            )
        };
        let report = admit_spec(&cardano.spec, cardano.golden.clone(), &cardano.policy);
        assert!(report.admitted, "{report:?}");

        let crossed = admit_spec(&babylon.spec, cardano.golden, &babylon.policy);
        assert!(!crossed.admitted);
        assert!(!crossed.golden_verified);
    }

    #[test]
    fn babylon_eots_admission_requires_the_governance_pin_and_honest_economics() {
        use crate::cross_domain::external::babylon_eots::test_support;

        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let economics = IntakeState::conservative_economics(1_000);
        let econ = DomainEconomics {
            routing_ceiling_atoms: 1_000,
            fee: ProverFee {
                base_atoms: 10_000,
                value_bps: 0,
            },
            challenge: ChallengeReward {
                bps_of_slash: 500,
                floor_atoms: 1,
            },
            unbonding_heights: 10,
        };

        // Nobody has installed a pin for the network: a registrant cannot
        // announce its own EOTS keys, whether it carries a table or none.
        assert_eq!(
            intake
                .register_domain(
                    babylon_request(Some(test_support::pinned()), economics, addr(9)),
                    None
                )
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        assert_eq!(
            intake
                .register_domain(babylon_request(None, economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // A pin is installed, but the registration carries a different
        // table: refused. The spec must equal the governance value.
        let mut foreign = test_support::pinned();
        foreign.epoch_keys[0].1 = test_support::public_key_for(0x5C);
        intake.pin_babylon_eots_anchor(test_support::NETWORK, test_support::pinned());
        assert_eq!(
            intake
                .register_domain(babylon_request(None, economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        assert_eq!(
            intake
                .register_domain(babylon_request(Some(foreign), economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        // The door compares the registration's table to the installed one by
        // equality; validity is enforced at install (governance) and at
        // admission. An invalid pin the registration echoes exactly therefore
        // passes the door and is refused by the admission circuit instead: the
        // golden vote cannot verify under an empty key table.
        let mut malformed = test_support::pinned();
        malformed.epoch_keys.clear();
        intake.pin_babylon_eots_anchor(test_support::NETWORK, malformed.clone());
        assert!(
            matches!(
                intake.register_domain(babylon_request(Some(malformed), economics, addr(9)), None),
                Err(IntakeError::AdmissionRefused {
                    golden_refusal: Some(_),
                    ..
                })
            ),
            "an empty key table cannot certify the golden vote"
        );

        // The governance pin, echoed exactly: admitted. Economics under
        // which lying pays are still refused before admission runs.
        intake.pin_babylon_eots_anchor(test_support::NETWORK, test_support::pinned());
        assert_eq!(
            intake
                .register_domain(
                    babylon_request(Some(test_support::pinned()), econ, addr(9)),
                    None
                )
                .unwrap_err(),
            IntakeError::DishonestEconomics
        );
        let key = intake
            .register_domain(
                babylon_request(Some(test_support::pinned()), economics, addr(9)),
                None,
            )
            .expect("a pinned Babylon registration is admitted");
        assert_eq!(
            key,
            DomainKey::from_parts(
                &crate::cross_domain::external::babylon_eots::eots_adapter_id(),
                test_support::NETWORK
            )
        );
        let entry = intake.entries.get(&key).expect("entry");
        let AdapterSpec::BabylonEots {
            pinned: Some(stored),
            ..
        } = &entry.spec
        else {
            panic!("the stored spec keeps the pin it was admitted under");
        };
        assert_eq!(stored, &test_support::pinned());
    }

    #[test]
    fn babylon_eots_equivocation_door_freezes_the_domain_and_refuses_a_foreign_provider() {
        use crate::cross_domain::external::babylon_eots::test_support;
        use crate::cross_domain::external::profile::DomainState;

        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let economics = IntakeState::conservative_economics(1_000);
        let pin = test_support::pinned();
        intake.pin_babylon_eots_anchor(test_support::NETWORK, pin.clone());
        let key = intake
            .register_domain(babylon_request(Some(pin.clone()), economics, addr(9)), None)
            .expect("register babylon");
        assert_eq!(
            intake.registry.domain(&key).expect("dom").record.state,
            DomainState::Admitted
        );

        // A real equivocation by a provider the pinned table does not name is
        // internally valid (both signatures verify under its own key) and is
        // still refused: it is not this domain's provider.
        let foreign = test_support::foreign_equivocation_proof(0x5C);
        foreign
            .check()
            .expect("the foreign proof is self-consistent");
        let refused = intake
            .adjudicate_babylon_eots_equivocation(&key, &foreign)
            .unwrap_err();
        assert!(
            refused.to_string().contains("does not name"),
            "refusal names the binding: {refused}"
        );
        assert_eq!(
            intake.registry.domain(&key).expect("dom").record.state,
            DomainState::Admitted
        );
        assert_eq!(
            intake
                .guard
                .record_of(&key)
                .map(|r| r.adverse_round_blocks.len())
                .unwrap_or(0),
            0,
            "a refused proof records no adverse round"
        );

        // The pinned provider's equivocation: adverse round recorded, the
        // domain frozen, and the door refuses a replay.
        let proof = test_support::equivocation_proof(&pin, test_support::PINNED_SEED);
        let (provider, _epoch) = intake
            .adjudicate_babylon_eots_equivocation(&key, &proof)
            .expect("the pinned provider's equivocation freezes the domain");
        assert_eq!(provider, proof.provider);
        assert_eq!(
            intake.registry.domain(&key).expect("dom").record.state,
            DomainState::Faulted
        );
        assert_eq!(
            intake
                .guard
                .record_of(&key)
                .expect("guard")
                .adverse_round_blocks
                .len(),
            1
        );
        assert!(matches!(
            intake.adjudicate_babylon_eots_equivocation(&key, &proof),
            Err(IntakeError::Registry(RegistryError::NotServing { .. }))
        ));

        // A door for another family refuses by name rather than by shape.
        let eth_key = register(&mut intake);
        assert!(matches!(
            intake.adjudicate_babylon_eots_equivocation(&eth_key, &proof),
            Err(IntakeError::Registry(
                RegistryError::DescriptorMismatch { .. }
            ))
        ));
    }

    /// The `NIPoPoW` registration under the fixture genesis pin, with the policy
    /// and economics the `NIPoPoW` tests in this module share. Probabilistic-work
    /// finality is not slashable by Budlum, so `require_slashable` is off.
    fn nipopow_request(
        genesis: Option<crate::cross_domain::external::nipopow::PinnedNipopowGenesis>,
        economics: DomainEconomics,
        poster: Address,
    ) -> RegistrationRequest {
        let (_, _, golden) = crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        let spec = AdapterSpec::NipopowSuperblock {
            network: golden.network.clone(),
            genesis,
        };
        let mut policy = VerificationPolicy::strict(0);
        policy.require_slashable = false;
        RegistrationRequest {
            versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
            spec,
            policy,
            economics,
            bond_atoms: economics.required_bond_atoms(),
            poster,
            golden,
        }
    }

    /// A pinned `NIPoPoW` domain takes a bonded prover's proof through the
    /// intake door: the attestation lands in the registry at the proof's
    /// finalized height, and the intake state digest moves with it.
    #[test]
    fn a_pinned_nipopow_domain_takes_evidence_and_moves_the_intake() {
        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let (pinned, bundle, golden) =
            crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        intake.pin_nipopow_genesis(golden.network.clone(), pinned.clone());
        let economics = IntakeState::conservative_economics(1_000);
        let key = intake
            .register_domain(nipopow_request(Some(pinned), economics, addr(9)), None)
            .expect("the governance genesis pin admits the NIPoPoW domain");
        let before = intake.state_digest().expect("digest");
        assert!(intake
            .registry
            .domain(&key)
            .expect("domain")
            .latest_attestation()
            .is_none());

        intake
            .bond_prover(&key, golden.submitter, economics.required_bond_atoms())
            .expect("bond the carrier");
        let attestation = intake
            .submit_evidence(&golden, None)
            .expect("a bonded prover's NIPoPoW proof is accepted");
        assert_eq!(attestation.height, bundle.suffix[0].height);
        assert_eq!(attestation.state_root, bundle.suffix[0].state_root);
        assert_eq!(
            intake
                .registry
                .domain(&key)
                .expect("domain")
                .latest_attestation()
                .map(|a| a.height),
            Some(bundle.suffix[0].height)
        );
        assert_ne!(intake.state_digest().expect("digest"), before);
    }

    /// Nobody freezes a proof-of-space domain with a key of their own: its
    /// anchor names no attestor, so two signatures accuse nobody.
    #[test]
    fn a_stranger_s_key_cannot_freeze_a_pospace_domain() {
        use crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage;

        let (_, pinned, _, golden) =
            crate::cross_domain::external::pospace_vdf::tests::build_fixture("chia-door", 5, 1);
        let spec = AdapterSpec::PoSpaceVdf {
            network: golden.network.clone(),
            pinned: Some(pinned),
        };
        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        intake.install_pinned_anchor(
            spec.network(),
            PinnedExternalAnchor::InlineSpec(
                spec.inline_spec_pin().expect("inline").expect("encodes"),
            ),
        );
        let economics = IntakeState::conservative_economics(1_000);
        let mut policy = VerificationPolicy::strict(110);
        policy.require_slashable = false;
        let key = intake
            .register_domain(
                RegistrationRequest {
                    versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
                    spec,
                    policy,
                    economics,
                    bond_atoms: economics.required_bond_atoms(),
                    poster: addr(9),
                    golden,
                },
                None,
            )
            .expect("the pinned proof-of-space domain is admitted");
        let before = intake.clone();
        let signed = |block: u8| SignedPoSpaceSignage {
            network: "chia-door".to_string(),
            sub_slot: 7,
            signage_index: 3,
            infusion_block_hash: [block; 32],
            signer_pq_pubkey: vec![0x42; 2_592],
            signature: vec![0x24; 4_627],
        };
        assert_eq!(
            intake.adjudicate_pospace_double_signage(&key, &signed(1), &signed(2)),
            Err(IntakeError::CommitteeNotPinned)
        );
        assert_eq!(intake, before, "a refused proof writes nothing");
    }

    #[test]
    fn nipopow_admission_requires_the_governance_genesis_pin() {
        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let (pinned, _, golden) =
            crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        let network = golden.network.clone();
        let econ = DomainEconomics {
            routing_ceiling_atoms: 1_000,
            fee: ProverFee {
                base_atoms: 10_000,
                value_bps: 0,
            },
            challenge: ChallengeReward {
                bps_of_slash: 500,
                floor_atoms: 1,
            },
            unbonding_heights: 10,
        };
        let economics = IntakeState::conservative_economics(1_000);

        // No genesis is installed: a registrant cannot nominate its own
        // genesis block and then certify superblocks against it, whether it
        // carries a pin or none.
        assert_eq!(
            intake
                .register_domain(nipopow_request(None, economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        assert_eq!(
            intake
                .register_domain(
                    nipopow_request(Some(pinned.clone()), economics, addr(9)),
                    None
                )
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // The pin is installed, but the registration carries a different
        // genesis: refused before admission. Even a pin whose *only*
        // difference is a tightened `k` is a different consensus statement and
        // does not pass the door by resembling the installed one.
        intake.pin_nipopow_genesis(network.clone(), pinned.clone());
        let mut foreign = pinned.clone();
        foreign.genesis_id = [0x5D; 32];
        assert_eq!(
            intake
                .register_domain(nipopow_request(None, economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        assert_eq!(
            intake
                .register_domain(nipopow_request(Some(foreign), economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        let mut tightened = pinned.clone();
        tightened.min_suffix_k += 1;
        assert_eq!(
            intake
                .register_domain(nipopow_request(Some(tightened), economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // The governance pin, echoed exactly: past the door, and then the
        // economically honest registration is admitted while a lying
        // fee/penalty shape is refused.
        assert_eq!(
            intake
                .register_domain(nipopow_request(Some(pinned.clone()), econ, addr(9)), None)
                .unwrap_err(),
            IntakeError::DishonestEconomics
        );
        let key = intake
            .register_domain(
                nipopow_request(Some(pinned.clone()), economics, addr(9)),
                None,
            )
            .expect("the governance genesis pin admits the NIPoPoW domain");
        assert_eq!(
            intake
                .registry
                .domain(&key)
                .expect("dom")
                .record
                .descriptor
                .id,
            crate::cross_domain::external::AdapterId::from_name(
                crate::cross_domain::external::nipopow::ADAPTER_NAME
            )
        );

        // The pin reaches the generic anchor door as well: it resolves by
        // family, and a zeroed field is refused at install rather than
        // installed as a genesis no evidence could ever clear.
        assert_eq!(
            intake
                .pinned_anchor(AnchorFamily::PoWSuccinct, &golden.network)
                .map(|a| a.family()),
            Some(AnchorFamily::PoWSuccinct)
        );
        let mut zeroed = pinned.clone();
        zeroed.pow_target = [0u8; 32];
        assert_eq!(
            intake
                .install_nipopow_genesis(golden.network.clone(), zeroed)
                .unwrap_err(),
            "the pinned NIPoPoW difficulty target is all zeroes"
        );
        let mut zeroed = pinned.clone();
        zeroed.min_suffix_k = 0;
        assert_eq!(
            intake
                .install_nipopow_genesis(golden.network.clone(), zeroed)
                .unwrap_err(),
            "the pinned NIPoPoW suffix stability parameter k is zero"
        );
        // A refused install leaves the good pin in place.
        assert_eq!(
            intake.pinned_nipopow_genesis.get(&golden.network).cloned(),
            Some(pinned.clone())
        );

        // And the settlement layer reads the same pin: probabilistic work with
        // the pinned suffix depth, never a slashable quorum.
        let guarantee =
            crate::consensus::universal_finality::FinalityGuarantee::for_external_spec_with_backing(
                &AdapterSpec::NipopowSuperblock {
                    network: network.clone(),
                    genesis: Some(pinned.clone()),
                },
                Some(
                    &crate::cross_domain::external::spec::SecurityBacking::Work {
                        difficulty_bits: 96,
                    },
                ),
            );
        assert_eq!(
            guarantee.reversibility,
            crate::consensus::universal_finality::FinalityReversibility::ProbabilisticWork {
                confirmations: pinned.min_suffix_k as u64
            }
        );
        assert!(!guarantee.slashable_backing);
        let unpinned =
            crate::consensus::universal_finality::FinalityGuarantee::for_external_spec_with_backing(
                &AdapterSpec::NipopowSuperblock {
                    network,
                    genesis: None,
                },
                Some(
                    &crate::cross_domain::external::spec::SecurityBacking::Work {
                        difficulty_bits: 96,
                    },
                ),
            );
        assert_eq!(
            unpinned.reversibility,
            crate::consensus::universal_finality::FinalityReversibility::ProbabilisticWork {
                confirmations: 0
            },
            "an unpinned spec promises no depth at all"
        );
    }

    /// The GHOSTDAG registration under the fixture checkpoint pin. Same shape
    /// as the `NIPoPoW` door: a blockDAG certificate proves finality inside *one*
    /// DAG, so the DAG's start point and its `k`-cluster parameters have to be
    /// governance values, echoed exactly.
    fn ghostdag_request(
        anchor: Option<crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor>,
        economics: DomainEconomics,
        poster: Address,
    ) -> RegistrationRequest {
        let (_, _, golden) = crate::cross_domain::external::ghostdag::tests::make_golden_fixture();
        let spec = AdapterSpec::Ghostdag {
            network: golden.network.clone(),
            anchor,
        };
        // The fixture DAG is mined at `1_700_000_00x`; a policy anchored at
        // wall-clock zero would refuse it as a future timestamp, which is the
        // clock rule doing its job rather than the door under test.
        let mut policy = VerificationPolicy::strict(1_700_000_100);
        policy.require_slashable = false;
        policy.min_depth = 3;
        policy.max_age = 3_600;
        RegistrationRequest {
            versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
            spec,
            policy,
            economics,
            bond_atoms: economics.required_bond_atoms(),
            poster,
            golden,
        }
    }

    #[test]
    fn ghostdag_admission_requires_the_governance_checkpoint_pin() {
        let mut intake = IntakeState::new();
        intake.on_block_committed(50);
        let (pinned, _, golden) =
            crate::cross_domain::external::ghostdag::tests::make_golden_fixture();
        let network = golden.network;
        let econ = DomainEconomics {
            routing_ceiling_atoms: 1_000,
            fee: ProverFee {
                base_atoms: 10_000,
                value_bps: 0,
            },
            challenge: ChallengeReward {
                bps_of_slash: 500,
                floor_atoms: 1,
            },
            unbonding_heights: 10,
        };
        let economics = IntakeState::conservative_economics(1_000);

        // No checkpoint installed: a registrant cannot nominate its own DAG
        // start point and then certify finality against it.
        assert_eq!(
            intake
                .register_domain(ghostdag_request(None, economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        assert_eq!(
            intake
                .register_domain(
                    ghostdag_request(Some(pinned.clone()), economics, addr(9)),
                    None
                )
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // Installed, but the registration carries a different checkpoint, a
        // wider `k`, or a shallower blue depth: all refused before admission.
        intake.pin_ghostdag_anchor(network.clone(), pinned.clone());
        let mut other_checkpoint = pinned.clone();
        other_checkpoint.anchor_hash = [0xB7; 32];
        assert_eq!(
            intake
                .register_domain(
                    ghostdag_request(Some(other_checkpoint), economics, addr(9)),
                    None
                )
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        let mut wider_k = pinned.clone();
        wider_k.k += 1;
        assert_eq!(
            intake
                .register_domain(ghostdag_request(Some(wider_k), economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        let mut shallower = pinned.clone();
        shallower.required_blue_depth = 1;
        assert_eq!(
            intake
                .register_domain(ghostdag_request(Some(shallower), economics, addr(9)), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // The governance pin, echoed exactly: past the door, then the honest
        // economics admits and the lying one is refused.
        assert_eq!(
            intake
                .register_domain(ghostdag_request(Some(pinned.clone()), econ, addr(9)), None)
                .unwrap_err(),
            IntakeError::DishonestEconomics
        );
        let key = intake
            .register_domain(
                ghostdag_request(Some(pinned.clone()), economics, addr(9)),
                None,
            )
            .expect("the governance checkpoint pin admits the GHOSTDAG domain");
        assert_eq!(
            intake
                .registry
                .domain(&key)
                .expect("dom")
                .record
                .descriptor
                .id,
            crate::cross_domain::external::AdapterId::from_name(
                crate::cross_domain::external::ghostdag::GHOSTDAG_ADAPTER_NAME
            )
        );
        assert_eq!(
            intake
                .pinned_anchor(AnchorFamily::Ghostdag, &network)
                .map(|a| a.family()),
            Some(AnchorFamily::Ghostdag)
        );

        // The checked install door names the zero field and leaves the good pin
        // in place.
        let mut zeroed = pinned.clone();
        zeroed.k = 0;
        assert_eq!(
            intake
                .install_ghostdag_anchor(network.clone(), zeroed)
                .unwrap_err(),
            "the pinned GHOSTDAG anticone parameter k is zero"
        );
        let mut zeroed = pinned.clone();
        zeroed.required_blue_depth = 0;
        assert_eq!(
            intake
                .install_ghostdag_anchor(network.clone(), zeroed)
                .unwrap_err(),
            "the pinned GHOSTDAG blue confirmation depth is zero"
        );
        assert_eq!(
            intake.pinned_ghostdag_anchors.get(&network).cloned(),
            Some(pinned.clone())
        );

        // Settlement reads the same pin: blue depth, never a slashable quorum.
        let observed = crate::cross_domain::external::spec::SecurityBacking::Work {
            difficulty_bits: 96,
        };
        let guarantee =
            crate::consensus::universal_finality::FinalityGuarantee::for_external_spec_with_backing(
                &AdapterSpec::Ghostdag {
                    network: network.clone(),
                    anchor: Some(pinned.clone()),
                },
                Some(&observed),
            );
        assert_eq!(
            guarantee.reversibility,
            crate::consensus::universal_finality::FinalityReversibility::ProbabilisticWork {
                confirmations: pinned.required_blue_depth
            }
        );
        assert!(!guarantee.slashable_backing);
        let unpinned =
            crate::consensus::universal_finality::FinalityGuarantee::for_external_spec_with_backing(
                &AdapterSpec::Ghostdag {
                    network,
                    anchor: None,
                },
                Some(&observed),
            );
        assert_eq!(
            unpinned.reversibility,
            crate::consensus::universal_finality::FinalityReversibility::ProbabilisticWork {
                confirmations: 0
            },
            "an unpinned spec promises no depth at all"
        );
    }

    #[test]
    fn additional_family_specs_build_report_their_network_and_roundtrip() {
        for spec in variant_table::inline_pinned_family_specs() {
            let expected_network = spec.network().to_string();
            let desc = spec.build(None, None).descriptor().id;
            let adapter = spec.build(None, None);
            assert_eq!(adapter.descriptor().id, desc, "stable descriptor id");
            let round: AdapterSpec = bincode::deserialize(&bincode::serialize(&spec).unwrap())
                .expect("bincode roundtrip");
            assert_eq!(round, spec, "bincode roundtrip equality");
            assert_eq!(round.network(), expected_network);
            assert!(!expected_network.is_empty());
        }
    }

    #[test]
    fn additional_family_specs_refuse_unpinned_registration() {
        let unpinned = [
            AdapterSpec::SolanaTowerBft {
                network: "solana-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::PoSpaceVdf {
                network: "chia-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::AptosJolteonBft {
                network: "aptos-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::NearDoomslugBft {
                network: "near-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::ChainKeyNiDkg {
                network: "ic-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::HeterogeneousMultiProver {
                network: "multiprover-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::StarkValidityRollup {
                network: "starknet-mainnet".to_string(),
                pinned: None,
            },
        ];
        for spec in unpinned {
            let mut state = IntakeState::new();
            let economics = IntakeState::conservative_economics(1_000_000);
            let versions = versions_for(&spec);
            let golden = golden_for(&spec);
            let err = state
                .register_domain(
                    RegistrationRequest {
                        spec,
                        policy: VerificationPolicy::strict(1_000),
                        economics,
                        versions,
                        bond_atoms: economics.required_bond_atoms(),
                        poster: addr(9),
                        golden,
                    },
                    None,
                )
                .unwrap_err();
            assert_eq!(
                err,
                IntakeError::CommitteeNotPinned,
                "an unpinned additional-family spec must be refused closed"
            );
        }
    }

    #[test]
    fn every_pinned_family_adapter_reports_its_trust_anchor_honestly() {
        use crate::cross_domain::external::babylon_eots::test_support as babylon_ts;

        let mut pinned_specs = variant_table::inline_pinned_family_specs();
        pinned_specs.push(AdapterSpec::BabylonEots {
            network: babylon_ts::NETWORK.to_string(),
            pinned: Some(babylon_ts::pinned()),
        });
        let (nipopow_pin, _, nipopow_golden) =
            crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        pinned_specs.push(AdapterSpec::NipopowSuperblock {
            network: nipopow_golden.network,
            genesis: Some(nipopow_pin),
        });
        let (ghostdag_pin, _, ghostdag_golden) =
            crate::cross_domain::external::ghostdag::tests::make_golden_fixture();
        pinned_specs.push(AdapterSpec::Ghostdag {
            network: ghostdag_golden.network,
            anchor: Some(ghostdag_pin),
        });
        // Every spec the door builds a pin for: the inline-pinned families plus
        // the three whose pins come from their own modules' fixtures.
        assert_eq!(
            pinned_specs.len(),
            variant_table::inline_pinned_family_specs().len() + 3,
            "every pinned family spec must be enumerated"
        );
        assert_eq!(pinned_specs.len(), 20);
        for spec in &pinned_specs {
            assert!(
                spec.build(None, None).has_pinned_trust_anchor(),
                "pinned {} adapter must report has_pinned_trust_anchor() == true",
                spec.network()
            );
        }

        let unpinned_specs = [
            AdapterSpec::SolanaTowerBft {
                network: "solana-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::PoSpaceVdf {
                network: "chia-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::AptosJolteonBft {
                network: "aptos-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::NearDoomslugBft {
                network: "near-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::ChainKeyNiDkg {
                network: "ic-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::BabylonEots {
                network: babylon_ts::NETWORK.to_string(),
                pinned: None,
            },
            AdapterSpec::NipopowSuperblock {
                network: "pow-mainnet".to_string(),
                genesis: None,
            },
            AdapterSpec::Ghostdag {
                network: "kaspa-mainnet".to_string(),
                anchor: None,
            },
            AdapterSpec::HeterogeneousMultiProver {
                network: "multiprover-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::StarkValidityRollup {
                network: "starknet-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::AuxPowPop {
                network: "auxpowpop-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::BasedPreconf {
                network: "basedpreconf-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::MinaSuccinctRecursive {
                network: "minasuccinctrecursive-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::OuroborosMithril {
                network: "ouroborosmithril-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::RestakingAvs {
                network: "restakingavs-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::SimplexBft {
                network: "simplexbft-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::StellarScp {
                network: "stellarscp-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::TonCatchainBft {
                network: "toncatchainbft-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::PolkadotGrandpa {
                network: "polkadotgrandpa-mainnet".to_string(),
                pinned: None,
            },
            AdapterSpec::AvalancheWarp {
                network: "avalanchewarp-mainnet".to_string(),
                pinned: None,
            },
        ];
        for spec in &unpinned_specs {
            assert!(
                !spec.build(None, None).has_pinned_trust_anchor(),
                "unpinned {} adapter must remain fail-closed (has_pinned_trust_anchor() == false)",
                spec.network()
            );
        }

        let mut no_keys_babylon = babylon_ts::pinned();
        no_keys_babylon.epoch_keys.clear();
        assert!(
            !AdapterSpec::BabylonEots {
                network: babylon_ts::NETWORK.to_string(),
                pinned: Some(no_keys_babylon),
            }
            .build(None, None)
            .has_pinned_trust_anchor(),
            "BabylonEots without epoch keys must remain fail-closed"
        );
    }

    /// A spec's bincode index is its declared position, and every variant
    /// round-trips on its own.
    ///
    /// `AdapterSpec` is persisted in consensus state with bincode, which
    /// writes a variant as its declaration index. Inserting or reordering a
    /// variant would reinterpret every registration already stored, so the
    /// order is pinned here: index `i` is the `i`-th declared variant, with
    /// no gap and no repeat.
    #[test]
    fn adapter_spec_bincode_index_is_its_declared_position() {
        let specs = variant_table::every_variant_unpinned();
        assert_eq!(specs.len(), variant_table::VARIANT_NAMES.len());
        for (position, spec) in specs.iter().enumerate() {
            assert_eq!(
                variant_table::declared_index(spec),
                position,
                "{} is listed out of declaration order",
                variant_table::variant_name(spec)
            );
            let bytes = bincode::serialize(spec).expect("a stored spec serializes");
            let index = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            assert_eq!(
                usize::try_from(index).expect("index fits"),
                position,
                "{} moved to bincode index {index}: stored registrations would be reinterpreted",
                variant_table::variant_name(spec)
            );
            let back: AdapterSpec =
                bincode::deserialize(&bytes).expect("the same bytes deserialize");
            assert_eq!(
                &back,
                spec,
                "{} must round-trip on its own",
                variant_table::variant_name(spec)
            );
        }
        for spec in variant_table::inline_pinned_family_specs() {
            let back: AdapterSpec =
                bincode::deserialize(&bincode::serialize(&spec).expect("a pinned spec serializes"))
                    .expect("a pinned spec deserializes");
            assert_eq!(back, spec);
        }
    }

    /// Every variant without its pin is refused at the door with exactly
    /// `CommitteeNotPinned`, collected over the whole table before failing.
    #[test]
    fn every_variant_refuses_registration_without_its_pin() {
        let mut leaks = Vec::new();
        for spec in variant_table::every_variant_unpinned() {
            let name = variant_table::variant_name(&spec);
            let mut state = IntakeState::new();
            let economics = IntakeState::conservative_economics(1_000_000);
            let versions = versions_for(&spec);
            let golden = golden_for(&spec);
            let outcome = state.register_domain(
                RegistrationRequest {
                    spec,
                    policy: VerificationPolicy::strict(1_000),
                    economics,
                    versions,
                    bond_atoms: economics.required_bond_atoms(),
                    poster: addr(9),
                    golden,
                },
                Some(Box::new(StrictTestBls)),
            );
            match outcome {
                Err(IntakeError::CommitteeNotPinned) => {}
                other => leaks.push(format!("{name}: {other:?}")),
            }
        }
        assert!(
            leaks.is_empty(),
            "unpinned specs not refused closed: {leaks:?}"
        );
    }

    /// An inline anchor is the registrant's word until governance pinned the
    /// same spec: a spec whose pin was never installed, a spec that differs
    /// from the installed pin in one byte of its anchor, and a pin installed
    /// for another network are each refused closed.
    #[test]
    fn an_inline_anchor_the_governance_did_not_pin_is_refused() {
        let register = |state: &mut IntakeState, spec: AdapterSpec| {
            let economics = IntakeState::conservative_economics(1_000_000);
            let versions = versions_for(&spec);
            let golden = golden_for(&spec);
            state
                .register_domain(
                    RegistrationRequest {
                        spec,
                        policy: VerificationPolicy::strict(1_000),
                        economics,
                        versions,
                        bond_atoms: economics.required_bond_atoms(),
                        poster: addr(9),
                        golden,
                    },
                    None,
                )
                .err()
        };
        let mut checked = 0usize;
        for spec in variant_table::inline_pinned_family_specs() {
            let Some(pin) = spec.inline_spec_pin() else {
                continue;
            };
            let pin = pin.expect("a pinned spec encodes");
            let name = variant_table::variant_name(&spec);
            assert!(
                PinnedExternalAnchor::InlineSpec(pin.clone())
                    .validate()
                    .is_ok(),
                "{name}: its own pin must validate"
            );

            let mut never_pinned = IntakeState::new();
            assert_eq!(
                register(&mut never_pinned, spec.clone()),
                Some(IntakeError::CommitteeNotPinned),
                "{name}: an uninstalled inline anchor was admitted"
            );

            let mut other_network = IntakeState::new();
            other_network.install_pinned_anchor(
                "some-other-network",
                PinnedExternalAnchor::InlineSpec(pin.clone()),
            );
            assert_eq!(
                register(&mut other_network, spec.clone()),
                Some(IntakeError::CommitteeNotPinned),
                "{name}: a pin for another network was accepted"
            );

            let mut forged = pin.clone();
            forged.spec_digest[0] ^= 1;
            let mut wrong_spec = IntakeState::new();
            wrong_spec
                .install_pinned_anchor(spec.network(), PinnedExternalAnchor::InlineSpec(forged));
            assert_eq!(
                register(&mut wrong_spec, spec.clone()),
                Some(IntakeError::CommitteeNotPinned),
                "{name}: a spec that differs from the pinned one was admitted"
            );
            assert_eq!(
                wrong_spec.pinned_anchor(AnchorFamily::InlineSpec, spec.network()),
                Some(PinnedExternalAnchor::InlineSpec({
                    let mut f = pin.clone();
                    f.spec_digest[0] ^= 1;
                    f
                })),
                "{name}: the installed pin reads back through the family view"
            );
            checked += 1;
        }
        assert_eq!(checked, 14, "every inline-anchored family is gated");

        let mut zero = IntakeState::new();
        let bad = PinnedInlineSpec {
            family: 0,
            spec_digest: [0u8; 32],
        };
        assert!(PinnedExternalAnchor::InlineSpec(bad.clone())
            .validate()
            .is_err());
        zero.install_pinned_anchor("x", PinnedExternalAnchor::InlineSpec(bad));
        assert!(
            zero.pinned_anchor(AnchorFamily::InlineSpec, "x").is_none(),
            "a malformed pin is never installed"
        );
        let not_inline = PinnedInlineSpec {
            family: crate::domain::finality_proof_model::ExternalVerifierFamily::EthereumGasperSync
                as u8,
            spec_digest: [7u8; 32],
        };
        assert!(
            PinnedExternalAnchor::InlineSpec(not_inline)
                .validate()
                .is_err(),
            "a family with its own anchor map cannot be pinned through the inline door"
        );
    }

    /// A pinned spec is not refused for a missing pin: the canary above is
    /// not red for everything.
    #[test]
    fn a_pinned_inline_spec_is_not_refused_for_a_missing_pin() {
        for spec in variant_table::inline_pinned_family_specs() {
            let name = spec.network().to_string();
            let mut state = IntakeState::new();
            // The Cardano family's inline tables must also be the ones
            // governance installed.
            if let AdapterSpec::OuroborosMithril {
                network,
                pinned: Some(pin),
            } = &spec
            {
                for stake in &pin.epochs {
                    state.pin_ouroboros_epoch(network.clone(), stake.clone());
                }
            }
            if let AdapterSpec::PolkadotGrandpa {
                network,
                pinned: Some(pin),
            } = &spec
            {
                state.install_pinned_anchor(network, PinnedExternalAnchor::Grandpa(pin.clone()));
            }
            if let AdapterSpec::AvalancheWarp {
                network,
                pinned: Some(pin),
            } = &spec
            {
                state.install_pinned_anchor(
                    network,
                    PinnedExternalAnchor::AvalancheSubnet(pin.clone()),
                );
            }
            if let Some(pin) = spec.inline_spec_pin() {
                state.install_pinned_anchor(
                    spec.network(),
                    PinnedExternalAnchor::InlineSpec(pin.expect("a pinned spec encodes")),
                );
            }
            let economics = IntakeState::conservative_economics(1_000_000);
            let versions = versions_for(&spec);
            let golden = golden_for(&spec);
            let outcome = state.register_domain(
                RegistrationRequest {
                    spec,
                    policy: VerificationPolicy::strict(1_000),
                    economics,
                    versions,
                    bond_atoms: economics.required_bond_atoms(),
                    poster: addr(9),
                    golden,
                },
                None,
            );
            assert_ne!(
                outcome.err(),
                Some(IntakeError::CommitteeNotPinned),
                "{name}: a pinned spec was refused as unpinned"
            );
        }
    }

    /// Every live variant resolves to exactly one built-in verifier family,
    /// the mapping is one-to-one, and an adapter built without its pin is
    /// refused by that family before a byte of evidence is read. The one
    /// variant whose signature profile is disabled advertises a kind no
    /// family resolves, so the bridge refuses it on its other branch, and it
    /// never claims a trust anchor, pinned or not.
    #[test]
    fn every_unpinned_adapter_is_refused_by_its_verifier_family() {
        use crate::domain::finality_proof_model::{ExternalShapeError, ExternalVerifierFamily};

        const DISABLED_PROFILES: [&str; 1] = ["HoneyBadgerBft"];
        let mut families = std::collections::BTreeSet::new();
        let mut disabled = Vec::new();
        for spec in variant_table::every_variant_unpinned() {
            let name = variant_table::variant_name(&spec);
            let adapter = spec.build(None, None);
            let descriptor = adapter.descriptor();
            assert!(
                !adapter.has_pinned_trust_anchor(),
                "{name}: an unpinned adapter claims a trust anchor"
            );
            let Some(family) =
                ExternalVerifierFamily::from_consensus_kind(&descriptor.consensus_kind)
            else {
                disabled.push(name);
                continue;
            };
            assert_eq!(family.consensus_kind(), descriptor.consensus_kind, "{name}");
            assert!(
                families.insert(family),
                "{name}: two variants resolve to {family:?}"
            );
            assert!(
                !adapter.has_pinned_trust_anchor(),
                "{name}: an unpinned adapter claims a trust anchor"
            );
            assert_eq!(
                family.verify_descriptor(&descriptor, adapter.has_pinned_trust_anchor()),
                Err(ExternalShapeError::MissingTrustAnchor { family }),
                "{name}: refused for the wrong reason"
            );
        }
        assert_eq!(
            disabled, DISABLED_PROFILES,
            "a live variant names no family"
        );
        assert_eq!(
            families.len() + disabled.len(),
            variant_table::VARIANT_NAMES.len()
        );
    }

    /// Every variant names the family its built adapter advertises, so the
    /// binding gate in `register_domain` passes the production adapters. The
    /// disabled `HoneyBadgerBFT` profile advertises a kind no family resolves,
    /// so the gate refuses it on top of its admission refusal.
    #[test]
    fn every_variant_is_bound_to_the_family_its_adapter_advertises() {
        let mut unbound = Vec::new();
        for spec in variant_table::every_variant_unpinned() {
            let name = variant_table::variant_name(&spec);
            let descriptor = spec.build(Some(Box::new(StrictTestBls)), None).descriptor();
            match spec.check_family_binding(&descriptor) {
                Ok(()) => assert_eq!(
                    spec.verifier_family().consensus_kind(),
                    descriptor.consensus_kind,
                    "{name}"
                ),
                Err(IntakeError::FamilyBindingMismatch { expected, found }) => {
                    assert_eq!(expected, spec.verifier_family().consensus_kind());
                    assert_eq!(found, descriptor.consensus_kind);
                    unbound.push(name);
                }
                Err(other) => panic!("{name}: unexpected refusal {other:?}"),
            }
        }
        assert_eq!(unbound, ["HoneyBadgerBft"]);
    }

    /// Every canonical verifier family has exactly one registration door.
    ///
    /// The match below is exhaustive over `ExternalVerifierFamily`, so a
    /// family added without a row stops compiling. Each row names the
    /// `AdapterSpec` variant that admits the family; the test then checks
    /// that this variant is declared, that it binds back to the same family,
    /// and that no two families share a door. A family with a verifier and a
    /// profile but no variant would be unreachable from any transaction.
    #[test]
    fn every_verifier_family_has_exactly_one_registration_door() {
        use crate::domain::finality_proof_model::ExternalVerifierFamily as Family;

        // One row per family. The macro writes the rows into an exhaustive
        // match and into the family list, so the list cannot miss a family.
        macro_rules! doors {
            ($($family:ident => $door:literal,)*) => {
                const fn door_of(family: Family) -> &'static str {
                    match family {
                        $(Family::$family => $door,)*
                    }
                }
                const EVERY_FAMILY: &[Family] = &[$(Family::$family,)*];
            };
        }
        doors! {
            EthereumGasperSync => "EthereumSync",
            BudZkVmExecution => "ZkVm",
            BitcoinNakamotoPow => "BitcoinSpv",
            TendermintBft => "TendermintCommit",
            CelestiaDas => "DataAvailability",
            HotStuffChainedBft => "HotStuffQc",
            BullsharkDagBft => "DagCertificate",
            CasperFfg => "CasperFfg",
            MysticetiDag => "MysticetiDag",
            BitVmCovenant => "BitVmCovenant",
            SolanaTowerBft => "SolanaTowerBft",
            PoSpaceVdf => "PoSpaceVdf",
            AptosJolteonBft => "AptosJolteonBft",
            NearDoomslugBft => "NearDoomslugBft",
            ChainKeyNiDkg => "ChainKeyNiDkg",
            BabylonEots => "BabylonEots",
            NipopowSuperblock => "NipopowSuperblock",
            GhostdagPow => "Ghostdag",
            HoneyBadgerBft => "HoneyBadgerBft",
            HeterogeneousMultiProver => "HeterogeneousMultiProver",
            StarkValidityRollup => "StarkValidityRollup",
            AuxPowPop => "AuxPowPop",
            BasedPreconf => "BasedPreconf",
            MinaSuccinctRecursive => "MinaSuccinctRecursive",
            OuroborosMithril => "OuroborosMithril",
            RestakingAvs => "RestakingAvs",
            SimplexBft => "SimplexBft",
            StellarScp => "StellarScp",
            TonCatchainBft => "TonCatchainBft",
            PolkadotGrandpa => "PolkadotGrandpa",
            AvalancheWarp => "AvalancheWarp",
        }

        let specs = variant_table::every_variant_unpinned();
        let mut families = std::collections::BTreeSet::new();
        for spec in &specs {
            let name = variant_table::variant_name(spec);
            let family = spec.verifier_family();
            assert_eq!(
                Family::from_consensus_kind(family.consensus_kind()),
                Some(family),
                "{name}: its family kind does not resolve back to the family"
            );
            assert_eq!(
                door_of(family),
                name,
                "{name} admits {family:?}, whose door is listed as another variant"
            );
            assert!(
                families.insert(family),
                "{name}: {family:?} has two registration doors"
            );
        }
        // Every family, read from the exhaustive table, is reached by the
        // variant its row names: a family with no declared variant has no door.
        for family in EVERY_FAMILY {
            let door = door_of(*family);
            let Some(index) = variant_table::VARIANT_NAMES.iter().position(|v| *v == door) else {
                panic!("{family:?} names {door}, which is not a declared variant");
            };
            assert_eq!(specs[index].verifier_family(), *family, "{door}");
        }
        assert_eq!(families.len(), EVERY_FAMILY.len());
        assert_eq!(families.len(), variant_table::VARIANT_NAMES.len());
    }

    /// A door that admits a family the bridge then refuses is worse than no
    /// door: the registrant pays a bond for a domain whose every proof is
    /// rejected. `ExternalVerifierFamily::verify_descriptor` is the bridge's
    /// check, so every pinned spec the door accepts must build an adapter
    /// that reports its trust anchor and passes its own family profile.
    #[test]
    fn every_pinned_family_spec_passes_its_own_verifier_profile() {
        use crate::cross_domain::external::babylon_eots::test_support as babylon_ts;
        use crate::domain::finality_proof_model::ExternalVerifierFamily;

        let mut pinned_specs = variant_table::inline_pinned_family_specs();
        pinned_specs.push(AdapterSpec::BabylonEots {
            network: babylon_ts::NETWORK.to_string(),
            pinned: Some(babylon_ts::pinned()),
        });
        let (nipopow_pin, _, nipopow_golden) =
            crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        pinned_specs.push(AdapterSpec::NipopowSuperblock {
            network: nipopow_golden.network,
            genesis: Some(nipopow_pin),
        });
        let (ghostdag_pin, _, ghostdag_golden) =
            crate::cross_domain::external::ghostdag::tests::make_golden_fixture();
        pinned_specs.push(AdapterSpec::Ghostdag {
            network: ghostdag_golden.network,
            anchor: Some(ghostdag_pin),
        });

        let mut refused = Vec::new();
        for spec in &pinned_specs {
            let name = variant_table::variant_name(spec);
            let adapter = spec.build(Some(Box::new(StrictTestBls)), None);
            let descriptor = adapter.descriptor();
            let Some(family) =
                ExternalVerifierFamily::from_consensus_kind(&descriptor.consensus_kind)
            else {
                refused.push(format!("{name}: advertises no canonical family"));
                continue;
            };
            assert_eq!(family, spec.verifier_family(), "{name}");
            if !adapter.has_pinned_trust_anchor() {
                refused.push(format!("{name}: a pinned spec reports no trust anchor"));
                continue;
            }
            if let Err(err) = family.verify_descriptor(&descriptor, true) {
                refused.push(format!("{name}: {err}"));
            }
        }
        assert!(
            refused.is_empty(),
            "the door admits families their own profile refuses: {refused:?}"
        );
        assert_eq!(pinned_specs.len(), 20);
    }

    /// A descriptor that names another family, or no family at all, is
    /// refused against the family the spec was registered as.
    #[test]
    fn family_binding_refuses_a_foreign_or_unknown_family_name() {
        let spec = eth_spec();
        let canonical = spec.build(Some(Box::new(StrictTestBls)), None).descriptor();
        assert_eq!(spec.check_family_binding(&canonical), Ok(()));
        for kind in ["nakamoto-pow", "not-a-registered-family", ""] {
            let mut drifted = canonical.clone();
            drifted.consensus_kind = kind.to_string();
            assert!(
                matches!(
                    spec.check_family_binding(&drifted),
                    Err(IntakeError::FamilyBindingMismatch { ref expected, ref found })
                        if expected == "gasper-pos" && found == kind
                ),
                "a descriptor naming {kind:?} must be refused"
            );
        }
    }

    /// The executor installs a `PinExternalAnchor` vote with
    /// `install_pinned_anchor` and registration reads the pin back by family.
    /// A family whose anchor lands in a map no reader looks at would leave its
    /// door closed on a chain that voted the pin through, while the vote still
    /// looked accepted. The disabled `HoneyBadgerBFT` profile is the opposite
    /// case: its vote installs nothing.
    #[test]
    fn a_governance_vote_installs_each_proof_of_work_anchor_under_its_own_key() {
        let (nipopow, _, nipopow_golden) =
            crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        let (ghostdag, _, ghostdag_golden) =
            crate::cross_domain::external::ghostdag::tests::make_golden_fixture();

        let mut intake = IntakeState::new();
        let cases = [
            (
                AnchorFamily::PoWSuccinct,
                nipopow_golden.network,
                PinnedExternalAnchor::Nipopow(nipopow),
            ),
            (
                AnchorFamily::Ghostdag,
                ghostdag_golden.network,
                PinnedExternalAnchor::Ghostdag(ghostdag),
            ),
        ];
        for (family, network, anchor) in cases {
            assert_eq!(intake.pinned_anchor(family, &network), None);
            let digest = anchor.digest().expect("digest");
            intake.install_pinned_anchor(&network, anchor.clone());
            assert_eq!(
                intake.pinned_anchor(family, &network),
                Some(anchor),
                "the {} vote must reach the family-keyed readback",
                family.as_str()
            );
            assert_eq!(
                intake.pinned_anchor_digest(family, &network),
                Ok(Some(digest)),
                "the {} digest is what a retargeting vote binds",
                family.as_str()
            );
        }
        assert_eq!(intake.pinned_nipopow_genesis.len(), 1);
        assert_eq!(intake.pinned_ghostdag_anchors.len(), 1);
        assert!(intake.pinned_bitcoin_anchors.is_empty());

        let honeybadger = PinnedExternalAnchor::HoneyBadger(
            crate::cross_domain::external::honeybadger_bft::PinnedHoneyBadgerCommittee {
                network_id: "hbbft-test".into(),
                genesis_hash: [1; 32],
                committee_epoch: 1,
                min_acs_epoch: 1,
                validators: vec![
                    crate::cross_domain::external::honeybadger_bft::HoneyBadgerValidator {
                        validator_id: [2; 32],
                        weight: 1,
                    },
                ],
            },
        );
        assert!(honeybadger.validate().is_err());
        intake.install_pinned_anchor("hbbft-test", honeybadger);
        assert!(intake.pinned_honeybadger_committees.is_empty());
        assert_eq!(
            intake.pinned_anchor(AnchorFamily::HoneyBadger, "hbbft-test"),
            None
        );
    }

    fn cardano_request(
        pin: crate::cross_domain::external::ouroboros_mithril::PinnedPraosEpochs,
    ) -> RegistrationRequest {
        let golden = crate::cross_domain::external::ouroboros_mithril::tests::golden_evidence();
        let economics = IntakeState::conservative_economics(1_000);
        let mut policy = VerificationPolicy::strict(0);
        policy.require_slashable = false;
        RegistrationRequest {
            versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
            spec: AdapterSpec::OuroborosMithril {
                network: golden.network.clone(),
                pinned: Some(pin),
            },
            policy,
            economics,
            bond_atoms: economics.required_bond_atoms(),
            poster: addr(9),
            golden,
        }
    }

    #[test]
    fn a_cardano_registration_carries_only_epochs_governance_pinned() {
        use crate::cross_domain::external::ouroboros_mithril::tests::{
            stake_distribution, CHAIN_ID, EPOCH, NETWORK,
        };
        use crate::cross_domain::external::ouroboros_mithril::{EpochStake, PinnedPraosEpochs};

        let stake = stake_distribution(EPOCH);
        let pin = |epochs: Vec<EpochStake>| PinnedPraosEpochs {
            chain_id: CHAIN_ID,
            epochs,
        };
        let mut intake = IntakeState::new();
        intake.on_block_committed(50);

        // Nothing pinned: the spec's own table certifies nothing.
        assert_eq!(
            intake
                .register_domain(cardano_request(pin(vec![stake.clone()])), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // A table with no signers, or with no stake, is not installed.
        let empty = EpochStake {
            epoch: EPOCH,
            signers: Vec::new(),
        };
        assert!(PinnedExternalAnchor::OuroborosEpoch(empty.clone())
            .validate()
            .is_err_and(|e| e.contains("no signers")));
        intake.install_pinned_anchor(NETWORK, PinnedExternalAnchor::OuroborosEpoch(empty));
        let mut broke = stake.clone();
        for signer in &mut broke.signers {
            signer.stake = 0;
        }
        assert!(PinnedExternalAnchor::OuroborosEpoch(broke.clone())
            .validate()
            .is_err_and(|e| e.contains("no stake")));
        intake.install_pinned_anchor(NETWORK, PinnedExternalAnchor::OuroborosEpoch(broke));
        assert!(intake.pinned_ouroboros_epochs.is_empty());

        // The vote installs the epoch; a spec that inflates one signer's stake,
        // or that adds an epoch nobody pinned, is still refused.
        intake.install_pinned_anchor(NETWORK, PinnedExternalAnchor::OuroborosEpoch(stake.clone()));
        let mut inflated = stake.clone();
        inflated.signers[0].stake *= 2;
        assert_eq!(
            intake
                .register_domain(cardano_request(pin(vec![inflated])), None)
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );
        assert_eq!(
            intake
                .register_domain(
                    cardano_request(pin(vec![stake.clone(), stake_distribution(EPOCH + 1)])),
                    None
                )
                .unwrap_err(),
            IntakeError::CommitteeNotPinned
        );

        // The genuine table admits.
        intake
            .register_domain(cardano_request(pin(vec![stake.clone()])), None)
            .expect("the pinned epoch admits");

        // The lookup is exact by epoch, the family view names the newest
        // epoch, and an older epoch cannot be pinned behind it.
        intake.install_pinned_anchor(
            NETWORK,
            PinnedExternalAnchor::OuroborosEpoch(stake_distribution(EPOCH + 1)),
        );
        assert_eq!(intake.pinned_ouroboros_epoch(NETWORK, EPOCH), Some(&stake));
        assert_eq!(
            intake.pinned_anchor(AnchorFamily::OuroborosEpoch, NETWORK),
            Some(PinnedExternalAnchor::OuroborosEpoch(stake_distribution(
                EPOCH + 1
            )))
        );
        intake.install_pinned_anchor(
            NETWORK,
            PinnedExternalAnchor::OuroborosEpoch(stake_distribution(EPOCH - 1)),
        );
        assert!(intake.pinned_ouroboros_epoch(NETWORK, EPOCH - 1).is_none());

        // The governance door and the genesis initializer write the same map.
        let mut governed = IntakeState::new();
        governed
            .install_pinned_anchor(NETWORK, PinnedExternalAnchor::OuroborosEpoch(stake.clone()));
        let mut genesis = IntakeState::new();
        genesis.pin_ouroboros_epoch(NETWORK, stake);
        assert_eq!(governed.state_digest(), genesis.state_digest());
    }
}
