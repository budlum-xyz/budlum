//! Rollup state roots read out of a finalized Ethereum parent.
//!
//! A rollup that settles on Ethereum writes its L2 state root into a storage
//! slot of its L1 settlement contract. Once Budlum holds a finalized
//! attestation of the parent's execution `state_root`, the rollup root needs
//! no further trust: an account proof opens the settlement contract against
//! that root, and storage proofs open the root, batch-height and model slots
//! against the contract's storage root.
//!
//! Two verdicts are kept apart:
//!
//! - **Finality.** The rollup leg depends on the proof model. A validity
//!   rollup's root is final once its verifier program is the pinned one. An
//!   optimistic root is final only after its challenge window has passed on
//!   the parent's own clock. A multi-prover root is final once the on-chain
//!   bitmap holds the required number of provers. The row's guarantee is the
//!   meet of the parent's guarantee and the rollup leg: a rollup is never
//!   stronger than the chain it settles on.
//! - **Data availability.** Either the parent carries the batch data, or a
//!   registered data-availability domain does. In the second case the
//!   settlement contract must commit, in a pinned slot, to the very blob
//!   commitment the DA domain attested; any other attestation on that domain
//!   says nothing about this batch.
//!
//! A row routes value only when both verdicts are established, and never more
//! than the parent's own live ceiling.
//!
//! WIRING: wired through `IntakeState::{register_rollup_domain,
//! submit_rollup_state_proof, retire_rollup_domain}` and
//! `ExternalDomainTx::{RegisterRollup, SubmitRollupStateProof, RetireRollup}`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::consensus::universal_finality::{FinalityGuarantee, FinalityReversibility};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::cross_domain::evm::account_proof::{self, AccountProofError};
use crate::cross_domain::evm::mpt;
use crate::cross_domain::external::prover::DomainEconomics;
use crate::cross_domain::external::spec::DomainKey;
use crate::crypto::facts::QuantumClass;
use crate::settlement::domains::CommitmentAttestation;

/// Shortest optimistic challenge window a rollup may declare, in seconds.
pub(crate) const MIN_ROLLUP_CHALLENGE_WINDOW_SECS: u64 = 3_600;

/// Longest rollup network identifier, in bytes.
const MAX_ROLLUP_NETWORK_BYTES: usize = 64;

/// Most provers an on-chain attestation bitmap may describe.
const MAX_ROLLUP_PROVERS: u8 = 32;

/// Rows kept per rollup; the lowest L2 heights are dropped first.
const MAX_ROLLUP_ROWS: usize = 256;

/// Ethereum's slot length since the merge.
const ETHEREUM_SECONDS_PER_SLOT: u64 = 12;

/// Tolerance of an established rollup leg. The leg itself is not a quorum
/// (a validity proof, or one honest challenger), so it never lowers the
/// parent's tolerance in the meet.
const ROLLUP_LEG_TOLERANCE_BPS: u16 = 10_000;

/// Beacon-chain genesis time of a known Ethereum network, keyed by the network
/// name an `EthereumSync` domain is registered under.
///
/// The finalized slot of a sync-committee attestation becomes a unix time only
/// through this table. A network not listed has no clock here, so an
/// optimistic rollup cannot settle on it.
#[must_use]
pub fn ethereum_genesis_time(network: &str) -> Option<u64> {
    match network {
        "mainnet" | "ethereum-mainnet" => Some(1_606_824_023),
        "sepolia" => Some(1_655_733_600),
        "holesky" => Some(1_695_902_400),
        "hoodi" => Some(1_742_213_400),
        _ => None,
    }
}

/// The unix time at which `slot` of `network` started.
#[must_use]
pub fn ethereum_slot_time(network: &str, slot: u64) -> Option<u64> {
    ethereum_genesis_time(network)?.checked_add(slot.checked_mul(ETHEREUM_SECONDS_PER_SLOT)?)
}

/// How the settlement contract decides that an L2 root is final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollupProofModel {
    /// Fault-proof rollup: the contract records when the root was proposed,
    /// and the root is final once `challenge_window_secs` have passed.
    OptimisticFaultProof {
        proposal_timestamp_slot: [u8; 32],
        challenge_window_secs: u64,
    },
    /// Validity rollup: the contract updates the root only after its verifier
    /// accepted a proof. The verifier program is pinned; when the contract
    /// keeps it in storage, `program_commitment_slot` names the slot and the
    /// proof must show the pinned value there.
    ValidityProof {
        verifier_program_commitment: [u8; 32],
        program_commitment_slot: Option<[u8; 32]>,
    },
    /// Several independent provers; the contract records which ones attested
    /// the current root as a bitmap (bit `i` for prover `i`).
    MultiProver {
        required_provers: u8,
        total_provers: u8,
        attestation_bitmap_slot: [u8; 32],
    },
}

/// Where the rollup's batch data is published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollupDaBinding {
    /// On the parent itself (calldata or blobs): the parent's finality covers it.
    ParentL1,
    /// On a registered data-availability domain. The settlement contract keeps
    /// the batch's blob commitment in `data_commitment_slot`, and that value
    /// must be what the DA domain attested at the submitted height.
    ExternalDaDomain {
        da_domain: DomainKey,
        min_samples: u16,
        data_commitment_slot: [u8; 32],
    },
}

/// The registered shape of a rollup settling on an Ethereum parent domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupDomainSpec {
    pub rollup_network: String,
    pub parent_domain: DomainKey,
    pub l1_rollup_contract: [u8; 20],
    pub expected_code_hash: Option<[u8; 32]>,
    pub state_root_slot: [u8; 32],
    pub batch_height_slot: [u8; 32],
    pub proof_model: RollupProofModel,
    pub da_binding: RollupDaBinding,
}

impl RollupDomainSpec {
    /// The slot the proof model reads besides the root and the height.
    fn model_slot(&self) -> Option<[u8; 32]> {
        match &self.proof_model {
            RollupProofModel::OptimisticFaultProof {
                proposal_timestamp_slot,
                ..
            } => Some(*proposal_timestamp_slot),
            RollupProofModel::ValidityProof {
                program_commitment_slot,
                ..
            } => *program_commitment_slot,
            RollupProofModel::MultiProver {
                attestation_bitmap_slot,
                ..
            } => Some(*attestation_bitmap_slot),
        }
    }

    /// Digest over every field of the spec, in the encoding the signing
    /// preimage of a registration uses. That encoding cannot fail, so no two
    /// specs share a digest through a fallback.
    #[must_use]
    pub fn spec_digest(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        crate::core::transaction::encode_rollup_domain_spec(self, &mut bytes);
        hash_fields_bytes(&[b"BDLM_ROLLUP_SPEC_V1", &bytes])
    }

    /// The rollup's domain key: its parent, its network name and its spec.
    #[must_use]
    pub fn domain_key(&self) -> DomainKey {
        DomainKey(hash_fields_bytes(&[
            b"BDLM_ROLLUP_DOMAIN_KEY_V1",
            &self.parent_domain.0,
            self.rollup_network.as_bytes(),
            &self.spec_digest(),
        ]))
    }

    /// Structural checks that need no chain state.
    ///
    /// # Errors
    ///
    /// The [`RollupVerifyError`] naming the first broken rule.
    pub fn validate(&self) -> Result<(), RollupVerifyError> {
        if self.rollup_network.is_empty()
            || self.rollup_network.len() > MAX_ROLLUP_NETWORK_BYTES
            || !self
                .rollup_network
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(RollupVerifyError::InvalidNetworkName);
        }
        if self.parent_domain.0 == [0u8; 32] {
            return Err(RollupVerifyError::ZeroParentDomain);
        }
        if self.l1_rollup_contract == [0u8; 20] {
            return Err(RollupVerifyError::ZeroRollupContract);
        }
        if let Some(expected) = &self.expected_code_hash {
            if *expected == [0u8; 32] || *expected == mpt::keccak256(&[]) {
                return Err(RollupVerifyError::EoaOrEmptyCodeHash);
            }
        }
        let mut slots = vec![self.state_root_slot, self.batch_height_slot];
        slots.extend(self.model_slot());
        if let RollupDaBinding::ExternalDaDomain {
            data_commitment_slot,
            ..
        } = &self.da_binding
        {
            slots.push(*data_commitment_slot);
        }
        let distinct: std::collections::BTreeSet<_> = slots.iter().collect();
        if distinct.len() != slots.len() {
            return Err(RollupVerifyError::DuplicateStorageSlots);
        }
        match &self.proof_model {
            RollupProofModel::OptimisticFaultProof {
                challenge_window_secs,
                ..
            } => {
                if *challenge_window_secs < MIN_ROLLUP_CHALLENGE_WINDOW_SECS {
                    return Err(RollupVerifyError::ChallengeWindowTooShort {
                        provided_secs: *challenge_window_secs,
                        min_secs: MIN_ROLLUP_CHALLENGE_WINDOW_SECS,
                    });
                }
            }
            RollupProofModel::ValidityProof {
                verifier_program_commitment,
                ..
            } => {
                if *verifier_program_commitment == [0u8; 32] {
                    return Err(RollupVerifyError::ZeroProgramCommitment);
                }
            }
            RollupProofModel::MultiProver {
                required_provers,
                total_provers,
                ..
            } => {
                if *required_provers < 2
                    || required_provers > total_provers
                    || *total_provers > MAX_ROLLUP_PROVERS
                {
                    return Err(RollupVerifyError::InvalidMultiProverQuorum {
                        required: *required_provers,
                        total: *total_provers,
                    });
                }
            }
        }
        if let RollupDaBinding::ExternalDaDomain {
            da_domain,
            min_samples,
            ..
        } = &self.da_binding
        {
            if da_domain.0 == [0u8; 32] || *da_domain == self.parent_domain || *min_samples == 0 {
                return Err(RollupVerifyError::InvalidDaBinding);
            }
        }
        Ok(())
    }
}

/// The signed registration of a rollup domain. The bond is a deposit the
/// poster takes back with `RetireRollup`; nothing slashes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupRegistrationRequest {
    pub spec: RollupDomainSpec,
    pub economics: DomainEconomics,
    pub bond_atoms: u128,
    pub poster: Address,
}

/// The signed proof of one rollup batch against a finalized parent height.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupStateProofSubmission {
    pub rollup_domain: DomainKey,
    pub l1_height: u64,
    pub account_proof: Vec<Vec<u8>>,
    pub state_root_proof: Vec<Vec<u8>>,
    pub batch_height_proof: Vec<Vec<u8>>,
    /// Opens the proof model's slot; empty when the model reads none.
    pub model_slot_proof: Vec<Vec<u8>>,
    /// Opens the DA commitment slot; empty for a parent-L1 binding.
    pub data_commitment_proof: Vec<Vec<u8>>,
    pub da_height: Option<u64>,
    pub submitter: Address,
}

/// Whether the batch's state transition is final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollupFinalityVerdict {
    Established,
    /// The optimistic root is still inside its challenge window.
    PendingChallengeWindow {
        remaining_secs: u64,
    },
    /// Fewer provers than required attested the root.
    PendingMultiProverQuorum {
        attested: u8,
        required: u8,
    },
}

impl RollupFinalityVerdict {
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self, Self::Established)
    }
}

/// Whether the batch's data is available, judged apart from finality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollupDaVerdict {
    /// The parent carries the data.
    OnParentL1,
    /// The bound DA domain attested the commitment the contract holds.
    Sampled {
        da_domain: DomainKey,
        da_height: u64,
        data_root: [u8; 32],
    },
    /// No attestation that covers this batch.
    Pending { reason: String },
}

impl RollupDaVerdict {
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self, Self::OnParentL1 | Self::Sampled { .. })
    }
}

/// The bound DA domain's attestation at the submitted height, as the intake
/// read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExternalDaSnapshot {
    pub da_domain: DomainKey,
    pub da_height: u64,
    pub data_root: [u8; 32],
    pub attested_min_samples: u16,
    pub da_guarantee: FinalityGuarantee,
}

/// The parent's finalized attestation the proofs are checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParentL1Snapshot {
    pub parent_domain: DomainKey,
    pub l1_height: u64,
    pub l1_state_root: [u8; 32],
    /// Unix time of the finalized parent block; `None` when the parent's
    /// network has no known clock.
    pub l1_unix_time: Option<u64>,
    pub parent_finality: FinalityGuarantee,
    pub parent_live_ceiling_atoms: u128,
}

/// One verified rollup batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifiedRollupRow {
    pub rollup_domain: DomainKey,
    pub parent_domain: DomainKey,
    pub l1_height: u64,
    pub l2_height: u64,
    pub state_root: [u8; 32],
    pub parent_l1_finality: FinalityGuarantee,
    pub rollup_proof_finality: FinalityGuarantee,
    pub composed_finality: FinalityGuarantee,
    pub finality_verdict: RollupFinalityVerdict,
    pub da_verdict: RollupDaVerdict,
    pub value_routing_ceiling_atoms: u128,
}

impl CertifiedRollupRow {
    /// Both the finality and the data-availability verdict are established.
    #[must_use]
    pub(crate) const fn both_established(&self) -> bool {
        self.finality_verdict.is_established() && self.da_verdict.is_established()
    }

    /// `finality=<..>|da=<..>`, for test assertions.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn verdict_summary(&self) -> String {
        let fin = match &self.finality_verdict {
            RollupFinalityVerdict::Established => "finality=established",
            RollupFinalityVerdict::PendingChallengeWindow { .. } => {
                "finality=pending-challenge-window"
            }
            RollupFinalityVerdict::PendingMultiProverQuorum { .. } => {
                "finality=pending-multiprover-quorum"
            }
        };
        let da = match &self.da_verdict {
            RollupDaVerdict::OnParentL1 => "da=parent-l1",
            RollupDaVerdict::Sampled { .. } => "da=sampled",
            RollupDaVerdict::Pending { .. } => "da=pending",
        };
        format!("{fin}|{da}")
    }
}

/// A registered rollup and the rows proven for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupDomainEntry {
    pub spec: RollupDomainSpec,
    pub economics: DomainEconomics,
    pub bond_atoms: u128,
    pub poster: Address,
    pub latest_established_l2_height: Option<u64>,
    pub rows_by_l2_height: BTreeMap<u64, CertifiedRollupRow>,
}

impl RollupDomainEntry {
    /// The row at the highest L2 height.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn latest_row(&self) -> Option<&CertifiedRollupRow> {
        self.rows_by_l2_height.values().next_back()
    }

    /// Whether a batch of this rollup has both its finality and its data
    /// availability. A later batch that still waits does not take that away.
    #[must_use]
    pub(crate) const fn has_established_row(&self) -> bool {
        self.latest_established_l2_height.is_some()
    }

    /// Forget the rows that rest on what `domain` attested at `height`, the
    /// parent's root or the data commitment: it was withdrawn as false.
    ///
    /// Left standing, a false row would keep the true one out at its height,
    /// and every true row below it.
    pub(crate) fn drop_rows_resting_on(&mut self, domain: &DomainKey, height: u64) {
        self.rows_by_l2_height.retain(|_, row| {
            let on_parent = row.parent_domain == *domain && row.l1_height == height;
            let on_data = matches!(
                &row.da_verdict,
                RollupDaVerdict::Sampled { da_domain, da_height, .. }
                    if da_domain == domain && *da_height == height
            );
            !on_parent && !on_data
        });
        self.latest_established_l2_height = self
            .rows_by_l2_height
            .iter()
            .rfind(|(_, row)| row.both_established())
            .map(|(l2_height, _)| *l2_height);
    }

    /// Record a verified row.
    ///
    /// A row below the highest established height is refused, and so is a
    /// different root or a weaker proof at a height whose row is established.
    /// A pending row may be replaced: an optimistic root can be disputed away
    /// and proposed again.
    pub(crate) fn record_verified_row(
        &mut self,
        row: CertifiedRollupRow,
    ) -> Result<(), RollupVerifyError> {
        if let Some(established) = self.latest_established_l2_height {
            if row.l2_height < established {
                return Err(RollupVerifyError::L2HeightRegression {
                    submitted: row.l2_height,
                    established,
                });
            }
        }
        if let Some(existing) = self.rows_by_l2_height.get(&row.l2_height) {
            if existing.both_established() {
                if existing.state_root != row.state_root {
                    return Err(RollupVerifyError::ConflictingStateRootAtSameHeight {
                        l2_height: row.l2_height,
                    });
                }
                // Anyone may submit a proof, and an older parent block or a
                // missing data attestation makes the same batch look unsettled.
                if !row.both_established() {
                    return Err(RollupVerifyError::AlreadyEstablished {
                        l2_height: row.l2_height,
                    });
                }
            }
        }
        let l2_height = row.l2_height;
        if row.both_established() {
            self.latest_established_l2_height = Some(
                self.latest_established_l2_height
                    .map_or(l2_height, |prev| prev.max(l2_height)),
            );
        }
        self.rows_by_l2_height.insert(l2_height, row);
        while self.rows_by_l2_height.len() > MAX_ROLLUP_ROWS {
            self.rows_by_l2_height.pop_first();
        }
        Ok(())
    }
}

/// Why a rollup spec or proof was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RollupVerifyError {
    #[error("rollup network name must be 1..={MAX_ROLLUP_NETWORK_BYTES} bytes of [A-Za-z0-9._-]")]
    InvalidNetworkName,
    #[error("rollup parent domain is the zero key")]
    ZeroParentDomain,
    #[error("rollup settlement contract is the zero address")]
    ZeroRollupContract,
    #[error("rollup settlement contract has no code")]
    EoaOrEmptyCodeHash,
    #[error("rollup settlement contract code does not match the pinned code hash")]
    CodeHashMismatch,
    #[error("rollup storage slots must be pairwise distinct")]
    DuplicateStorageSlots,
    #[error("challenge window {provided_secs}s is below the minimum {min_secs}s")]
    ChallengeWindowTooShort { provided_secs: u64, min_secs: u64 },
    #[error("validity rollup verifier program commitment is zero")]
    ZeroProgramCommitment,
    #[error("the contract's verifier program is not the pinned one")]
    ProgramCommitmentMismatch,
    #[error("a proof was supplied for a slot the spec does not read")]
    UnexpectedSlotProof,
    #[error("invalid multi-prover quorum {required}-of-{total}")]
    InvalidMultiProverQuorum { required: u8, total: u8 },
    #[error("multi-prover bitmap sets bits above total_provers")]
    InvalidMultiProverBitmap,
    #[error("invalid external DA binding")]
    InvalidDaBinding,
    #[error("the parent domain does not attest an Ethereum execution state root")]
    ParentL1MissingStateRootAttestation,
    #[error("the parent's network has no known clock for an optimistic rollup")]
    ParentClockUnknown,
    #[error("proof names another rollup, parent or parent height")]
    ParentDomainMismatch,
    #[error("account or storage proof refused: {0}")]
    MptAccountOrStorage(AccountProofError),
    #[error("rollup state root slot is empty")]
    MissingOrZeroStateRoot,
    #[error("rollup batch height slot is empty or wider than u64")]
    InvalidBatchHeightSlot,
    #[error("proposal timestamp is empty, wider than u64, or after the parent block")]
    InvalidProposalTimestamp,
    #[error("L2 height {submitted} is below the established height {established}")]
    L2HeightRegression { submitted: u64, established: u64 },
    #[error("a different root is already established at L2 height {l2_height}")]
    ConflictingStateRootAtSameHeight { l2_height: u64 },
    #[error("the batch at L2 height {l2_height} is established; this proof shows less")]
    AlreadyEstablished { l2_height: u64 },
}

impl From<AccountProofError> for RollupVerifyError {
    fn from(err: AccountProofError) -> Self {
        Self::MptAccountOrStorage(err)
    }
}

fn decode_u64_word(word: Option<[u8; 32]>) -> Option<u64> {
    let bytes = word?;
    let (high, low) = bytes.split_at(24);
    if high.iter().any(|b| *b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(low.try_into().ok()?))
}

fn decode_bitmap_word(word: Option<[u8; 32]>, total_provers: u8) -> Option<u32> {
    let bytes = word.unwrap_or([0u8; 32]);
    let (high, low) = bytes.split_at(28);
    if high.iter().any(|b| *b != 0) {
        return None;
    }
    let raw = u32::from_be_bytes(low.try_into().ok()?);
    if total_provers < 32 && raw >> u32::from(total_provers) != 0 {
        return None;
    }
    Some(raw)
}

const fn unestablished_leg() -> FinalityGuarantee {
    FinalityGuarantee {
        reversibility: FinalityReversibility::DeterministicQuorum,
        quantum_posture: QuantumClass::Classical,
        attestation: CommitmentAttestation {
            state_root: false,
            tx_root: false,
            event_root: false,
            parent: false,
            hub_echo: false,
        },
        slashable_backing: false,
        fault_tolerance_bps: 0,
        data_availability: false,
    }
}

const fn established_leg(reversibility: FinalityReversibility) -> FinalityGuarantee {
    FinalityGuarantee {
        reversibility,
        quantum_posture: QuantumClass::Classical,
        attestation: CommitmentAttestation {
            state_root: true,
            tx_root: false,
            event_root: false,
            parent: false,
            hub_echo: false,
        },
        slashable_backing: false,
        fault_tolerance_bps: ROLLUP_LEG_TOLERANCE_BPS,
        data_availability: false,
    }
}

fn read_slot(
    proof: &[Vec<u8>],
    storage_root: &[u8; 32],
    slot: &[u8; 32],
) -> Result<Option<[u8; 32]>, RollupVerifyError> {
    Ok(account_proof::verify_storage(proof, storage_root, slot)?)
}

fn judge_external_da(
    da_domain: &DomainKey,
    min_samples: u16,
    committed: Option<[u8; 32]>,
    snapshot: Result<Option<ExternalDaSnapshot>, String>,
) -> RollupDaVerdict {
    let pending = |reason: String| RollupDaVerdict::Pending { reason };
    let snap = match snapshot {
        Ok(Some(snap)) => snap,
        Ok(None) => return pending("no DA attestation was named".into()),
        Err(reason) => return pending(reason),
    };
    if snap.da_domain != *da_domain {
        return pending("the DA attestation is from another domain".into());
    }
    if snap.attested_min_samples < min_samples {
        return pending(format!(
            "the DA domain samples {} shares, below the required {min_samples}",
            snap.attested_min_samples
        ));
    }
    if snap.da_guarantee.fault_tolerance_bps == 0 || snap.data_root == [0u8; 32] {
        return pending("the DA attestation carries no tolerance or a zero root".into());
    }
    match committed {
        Some(root) if root == snap.data_root => RollupDaVerdict::Sampled {
            da_domain: snap.da_domain,
            da_height: snap.da_height,
            data_root: snap.data_root,
        },
        Some(_) => pending("the contract commits to another blob than the one attested".into()),
        None => pending("the contract holds no data commitment".into()),
    }
}

/// Verify one rollup batch against a finalized parent height.
///
/// The account proof opens the settlement contract against the parent's
/// finalized execution root; the storage proofs open the L2 root, the batch
/// height, the proof model's slot and, for an external DA binding, the data
/// commitment. Verdicts that are not established are reported, not refused:
/// the row is recorded with a zero ceiling.
pub(crate) fn verify_rollup_state_proof(
    spec: &RollupDomainSpec,
    declared_ceiling_atoms: u128,
    parent: &ParentL1Snapshot,
    proof: &RollupStateProofSubmission,
    external_da: Result<Option<ExternalDaSnapshot>, String>,
) -> Result<CertifiedRollupRow, RollupVerifyError> {
    spec.validate()?;
    let rollup_domain = spec.domain_key();
    if parent.parent_domain != spec.parent_domain
        || proof.rollup_domain != rollup_domain
        || proof.l1_height != parent.l1_height
    {
        return Err(RollupVerifyError::ParentDomainMismatch);
    }
    if !parent.parent_finality.attestation.state_root
        || parent.parent_finality.fault_tolerance_bps == 0
    {
        return Err(RollupVerifyError::ParentL1MissingStateRootAttestation);
    }

    let account = account_proof::verify_account(
        &proof.account_proof,
        &parent.l1_state_root,
        &spec.l1_rollup_contract,
    )?;
    if account.code_hash == [0u8; 32] || account.code_hash == mpt::keccak256(&[]) {
        return Err(RollupVerifyError::EoaOrEmptyCodeHash);
    }
    if let Some(expected) = &spec.expected_code_hash {
        if account.code_hash != *expected {
            return Err(RollupVerifyError::CodeHashMismatch);
        }
    }

    let state_root = read_slot(
        &proof.state_root_proof,
        &account.storage_root,
        &spec.state_root_slot,
    )?
    .filter(|root| *root != [0u8; 32])
    .ok_or(RollupVerifyError::MissingOrZeroStateRoot)?;
    let l2_height = decode_u64_word(read_slot(
        &proof.batch_height_proof,
        &account.storage_root,
        &spec.batch_height_slot,
    )?)
    .ok_or(RollupVerifyError::InvalidBatchHeightSlot)?;

    let (finality_verdict, rollup_proof_finality) = match &spec.proof_model {
        RollupProofModel::OptimisticFaultProof {
            proposal_timestamp_slot,
            challenge_window_secs,
        } => {
            let now = parent
                .l1_unix_time
                .ok_or(RollupVerifyError::ParentClockUnknown)?;
            let proposed = decode_u64_word(read_slot(
                &proof.model_slot_proof,
                &account.storage_root,
                proposal_timestamp_slot,
            )?)
            .filter(|ts| *ts != 0 && *ts <= now)
            .ok_or(RollupVerifyError::InvalidProposalTimestamp)?;
            let elapsed = now - proposed;
            if elapsed < *challenge_window_secs {
                (
                    RollupFinalityVerdict::PendingChallengeWindow {
                        remaining_secs: challenge_window_secs - elapsed,
                    },
                    unestablished_leg(),
                )
            } else {
                (
                    RollupFinalityVerdict::Established,
                    established_leg(FinalityReversibility::DeterministicQuorum),
                )
            }
        }
        RollupProofModel::ValidityProof {
            verifier_program_commitment,
            program_commitment_slot,
        } => {
            match program_commitment_slot {
                Some(slot) => {
                    let onchain = read_slot(&proof.model_slot_proof, &account.storage_root, slot)?;
                    if onchain != Some(*verifier_program_commitment) {
                        return Err(RollupVerifyError::ProgramCommitmentMismatch);
                    }
                }
                None if !proof.model_slot_proof.is_empty() => {
                    return Err(RollupVerifyError::UnexpectedSlotProof);
                }
                None => {}
            }
            (
                RollupFinalityVerdict::Established,
                established_leg(FinalityReversibility::CryptographicValidity),
            )
        }
        RollupProofModel::MultiProver {
            required_provers,
            total_provers,
            attestation_bitmap_slot,
        } => {
            let bitmap = decode_bitmap_word(
                read_slot(
                    &proof.model_slot_proof,
                    &account.storage_root,
                    attestation_bitmap_slot,
                )?,
                *total_provers,
            )
            .ok_or(RollupVerifyError::InvalidMultiProverBitmap)?;
            let attested = u8::try_from(bitmap.count_ones()).unwrap_or(u8::MAX);
            if attested < *required_provers {
                (
                    RollupFinalityVerdict::PendingMultiProverQuorum {
                        attested,
                        required: *required_provers,
                    },
                    unestablished_leg(),
                )
            } else {
                (
                    RollupFinalityVerdict::Established,
                    established_leg(FinalityReversibility::DeterministicQuorum),
                )
            }
        }
    };

    let da_verdict = match &spec.da_binding {
        RollupDaBinding::ParentL1 => {
            if !proof.data_commitment_proof.is_empty() {
                return Err(RollupVerifyError::UnexpectedSlotProof);
            }
            RollupDaVerdict::OnParentL1
        }
        RollupDaBinding::ExternalDaDomain {
            da_domain,
            min_samples,
            data_commitment_slot,
        } => {
            let committed = read_slot(
                &proof.data_commitment_proof,
                &account.storage_root,
                data_commitment_slot,
            )?;
            judge_external_da(da_domain, *min_samples, committed, external_da)
        }
    };

    let composed_finality = parent.parent_finality.meet(&rollup_proof_finality);
    let routes = finality_verdict.is_established()
        && da_verdict.is_established()
        && composed_finality.attestation.state_root
        && composed_finality.fault_tolerance_bps > 0;
    let value_routing_ceiling_atoms = if routes {
        declared_ceiling_atoms.min(parent.parent_live_ceiling_atoms)
    } else {
        0
    };

    Ok(CertifiedRollupRow {
        rollup_domain,
        parent_domain: parent.parent_domain,
        l1_height: parent.l1_height,
        l2_height,
        state_root,
        parent_l1_finality: parent.parent_finality,
        rollup_proof_finality,
        composed_finality,
        finality_verdict,
        da_verdict,
        value_routing_ceiling_atoms,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cross_domain::evm::rlp::{self, Item};

    fn uint_bytes(value: u128) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        bytes[first..].to_vec()
    }

    /// A Yellow-Paper trie over `entries` (already-hashed keys): its root and
    /// every node, which serves as the proof for any key.
    fn build_trie(entries: &[([u8; 32], Vec<u8>)]) -> ([u8; 32], Vec<Vec<u8>>) {
        let mut items: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|(k, v)| (mpt::to_nibbles(k), v.clone()))
            .collect();
        items.sort();
        let mut nodes = Vec::new();
        let root = build_node(&items, &mut nodes);
        let hash = mpt::keccak256(&root);
        nodes.push(root);
        (hash, nodes)
    }

    fn build_node(items: &[(Vec<u8>, Vec<u8>)], out: &mut Vec<Vec<u8>>) -> Vec<u8> {
        if let [(nibbles, value)] = items {
            return rlp::encode(&Item::List(vec![
                Item::String(mpt::hp_encode(nibbles, true)),
                Item::String(value.clone()),
            ]));
        }
        let first = &items[0].0;
        let shared = items[1..]
            .iter()
            .map(|(n, _)| first.iter().zip(n).take_while(|(a, b)| a == b).count())
            .min()
            .unwrap_or(0);
        if shared > 0 {
            let rest: Vec<_> = items
                .iter()
                .map(|(n, v)| (n[shared..].to_vec(), v.clone()))
                .collect();
            let child = build_node(&rest, out);
            return rlp::encode(&Item::List(vec![
                Item::String(mpt::hp_encode(&first[..shared], false)),
                child_ref(child, out),
            ]));
        }
        let mut branches: Vec<Item> = (0..16).map(|_| Item::String(Vec::new())).collect();
        type Pair = (Vec<u8>, Vec<u8>);
        let mut buckets: BTreeMap<u8, Vec<Pair>> = BTreeMap::new();
        for (n, v) in items {
            buckets
                .entry(n[0])
                .or_default()
                .push((n[1..].to_vec(), v.clone()));
        }
        for (index, group) in buckets {
            let child = build_node(&group, out);
            branches[usize::from(index)] = child_ref(child, out);
        }
        branches.push(Item::String(Vec::new()));
        rlp::encode(&Item::List(branches))
    }

    fn child_ref(child: Vec<u8>, out: &mut Vec<Vec<u8>>) -> Item {
        if child.len() < 32 {
            rlp::decode(&child).expect("a node this module encoded decodes")
        } else {
            let hash = mpt::keccak256(&child);
            out.push(child);
            Item::String(hash.to_vec())
        }
    }

    pub(crate) fn u64_word(v: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    }

    /// The state root, the code hash, the account proof and the storage
    /// proof of an L1 fixture.
    pub(crate) type L1Fixture = ([u8; 32], [u8; 32], Vec<Vec<u8>>, Vec<Vec<u8>>);

    /// An L1 state with one contract holding `slots`.
    pub(crate) fn l1_fixture(
        contract: [u8; 20],
        code: &[u8],
        slots: &[([u8; 32], [u8; 32])],
    ) -> L1Fixture {
        let storage: Vec<([u8; 32], Vec<u8>)> = slots
            .iter()
            .map(|(slot, word)| {
                let first = word.iter().position(|b| *b != 0).unwrap_or(word.len());
                (
                    mpt::keccak256(slot),
                    rlp::encode(&Item::String(word[first..].to_vec())),
                )
            })
            .collect();
        let (storage_root, storage_nodes) = build_trie(&storage);
        let code_hash = mpt::keccak256(code);
        let account = rlp::encode(&Item::List(vec![
            Item::String(uint_bytes(1)),
            Item::String(uint_bytes(0)),
            Item::String(storage_root.to_vec()),
            Item::String(code_hash.to_vec()),
        ]));
        let (state_root, account_nodes) = build_trie(&[(mpt::keccak256(&contract), account)]);
        (state_root, code_hash, account_nodes, storage_nodes)
    }

    fn parent_guarantee() -> FinalityGuarantee {
        let mut g = FinalityGuarantee::settlement_hub();
        g.quantum_posture = QuantumClass::Classical;
        g.slashable_backing = false;
        g
    }

    fn parent(domain: DomainKey, root: [u8; 32], unix: Option<u64>) -> ParentL1Snapshot {
        ParentL1Snapshot {
            parent_domain: domain,
            l1_height: 9_000,
            l1_state_root: root,
            l1_unix_time: unix,
            parent_finality: parent_guarantee(),
            parent_live_ceiling_atoms: 500_000,
        }
    }

    fn submission(
        spec: &RollupDomainSpec,
        account: Vec<Vec<u8>>,
        storage: &[Vec<u8>],
        model: bool,
    ) -> RollupStateProofSubmission {
        RollupStateProofSubmission {
            rollup_domain: spec.domain_key(),
            l1_height: 9_000,
            account_proof: account,
            state_root_proof: storage.to_vec(),
            batch_height_proof: storage.to_vec(),
            model_slot_proof: if model { storage.to_vec() } else { Vec::new() },
            data_commitment_proof: Vec::new(),
            da_height: None,
            submitter: Address::from([9u8; 32]),
        }
    }

    const CONTRACT: [u8; 20] = [0x42; 20];
    const ROOT_SLOT: [u8; 32] = [0x01; 32];
    const HEIGHT_SLOT: [u8; 32] = [0x02; 32];
    const MODEL_SLOT: [u8; 32] = [0x03; 32];
    const DATA_SLOT: [u8; 32] = [0x04; 32];

    fn optimistic_spec(parent_domain: DomainKey, code_hash: [u8; 32]) -> RollupDomainSpec {
        RollupDomainSpec {
            rollup_network: "op-rollup".to_string(),
            parent_domain,
            l1_rollup_contract: CONTRACT,
            expected_code_hash: Some(code_hash),
            state_root_slot: ROOT_SLOT,
            batch_height_slot: HEIGHT_SLOT,
            proof_model: RollupProofModel::OptimisticFaultProof {
                proposal_timestamp_slot: MODEL_SLOT,
                challenge_window_secs: 604_800,
            },
            da_binding: RollupDaBinding::ParentL1,
        }
    }

    #[test]
    fn an_optimistic_root_routes_nothing_inside_its_window_and_matures_after_it() {
        let parent_key = DomainKey([0xAA; 32]);
        let proposed = 1_700_000_000u64;
        let (l1_root, code_hash, account, storage) = l1_fixture(
            CONTRACT,
            b"OUTPUT_ORACLE",
            &[
                (ROOT_SLOT, [0x77; 32]),
                (HEIGHT_SLOT, u64_word(12_345)),
                (MODEL_SLOT, u64_word(proposed)),
            ],
        );
        let spec = optimistic_spec(parent_key, code_hash);
        spec.validate().expect("valid spec");
        let sub = submission(&spec, account, &storage, true);

        let early = verify_rollup_state_proof(
            &spec,
            150_000,
            &parent(parent_key, l1_root, Some(proposed + 3_600)),
            &sub,
            Ok(None),
        )
        .expect("the proof verifies inside the window");
        assert_eq!(
            early.finality_verdict,
            RollupFinalityVerdict::PendingChallengeWindow {
                remaining_secs: 604_800 - 3_600
            }
        );
        assert!(early.da_verdict.is_established());
        assert_eq!(early.composed_finality.fault_tolerance_bps, 0);
        assert_eq!(early.value_routing_ceiling_atoms, 0);
        assert_eq!(
            early.verdict_summary(),
            "finality=pending-challenge-window|da=parent-l1"
        );

        let matured = verify_rollup_state_proof(
            &spec,
            150_000,
            &parent(parent_key, l1_root, Some(proposed + 604_800)),
            &sub,
            Ok(None),
        )
        .expect("the proof verifies after the window");
        assert!(matured.both_established());
        assert_eq!(matured.state_root, [0x77; 32]);
        assert_eq!(matured.l2_height, 12_345);
        assert_eq!(
            matured.composed_finality,
            parent_guarantee().meet(&matured.rollup_proof_finality)
        );
        assert_eq!(
            matured.composed_finality.fault_tolerance_bps,
            parent_guarantee().fault_tolerance_bps,
            "the rollup is never stronger than its parent"
        );
        assert_eq!(matured.value_routing_ceiling_atoms, 150_000);

        // Without a clock for the parent, an optimistic root cannot settle.
        assert_eq!(
            verify_rollup_state_proof(
                &spec,
                150_000,
                &parent(parent_key, l1_root, None),
                &sub,
                Ok(None)
            ),
            Err(RollupVerifyError::ParentClockUnknown)
        );
        // A proposal after the parent block is not a proposal it can contain.
        assert_eq!(
            verify_rollup_state_proof(
                &spec,
                150_000,
                &parent(parent_key, l1_root, Some(proposed - 1)),
                &sub,
                Ok(None)
            ),
            Err(RollupVerifyError::InvalidProposalTimestamp)
        );
    }

    #[test]
    fn a_forged_proof_another_contract_or_a_lowered_ceiling_parent_is_refused() {
        let parent_key = DomainKey([0xAB; 32]);
        let (l1_root, code_hash, account, storage) = l1_fixture(
            CONTRACT,
            b"OUTPUT_ORACLE",
            &[
                (ROOT_SLOT, [0x77; 32]),
                (HEIGHT_SLOT, u64_word(5)),
                (MODEL_SLOT, u64_word(1_000)),
            ],
        );
        let spec = optimistic_spec(parent_key, code_hash);
        let sub = submission(&spec, account.clone(), &storage, true);
        let at = |root| parent(parent_key, root, Some(1_000 + 604_800));

        // Another parent root: the account proof does not open.
        assert!(matches!(
            verify_rollup_state_proof(&spec, 1, &at([0x99; 32]), &sub, Ok(None)),
            Err(RollupVerifyError::MptAccountOrStorage(_))
        ));
        // Another code hash pinned: the contract is not the registered one.
        let mut other_code = spec.clone();
        other_code.expected_code_hash = Some([0x5A; 32]);
        let other_sub = submission(&other_code, account, &storage, true);
        assert_eq!(
            verify_rollup_state_proof(&other_code, 1, &at(l1_root), &other_sub, Ok(None)),
            Err(RollupVerifyError::CodeHashMismatch)
        );
        // A forged storage node: the root slot no longer opens.
        let mut forged = storage;
        if let Some(node) = forged.last_mut() {
            if let Some(byte) = node.last_mut() {
                *byte ^= 1;
            }
        }
        let forged_sub = RollupStateProofSubmission {
            state_root_proof: forged,
            ..sub.clone()
        };
        assert!(matches!(
            verify_rollup_state_proof(&spec, 1, &at(l1_root), &forged_sub, Ok(None)),
            Err(RollupVerifyError::MptAccountOrStorage(_))
        ));
        // A proof submitted for another rollup key is refused before any work.
        let wrong_key = RollupStateProofSubmission {
            rollup_domain: DomainKey([0x01; 32]),
            ..sub.clone()
        };
        assert_eq!(
            verify_rollup_state_proof(&spec, 1, &at(l1_root), &wrong_key, Ok(None)),
            Err(RollupVerifyError::ParentDomainMismatch)
        );
        // A parent that attests no state root cannot carry a rollup.
        let mut blind = at(l1_root);
        blind.parent_finality.attestation.state_root = false;
        assert_eq!(
            verify_rollup_state_proof(&spec, 1, &blind, &sub, Ok(None)),
            Err(RollupVerifyError::ParentL1MissingStateRootAttestation)
        );
        // The ceiling never exceeds the parent's own live ceiling.
        let row = verify_rollup_state_proof(&spec, u128::MAX, &at(l1_root), &sub, Ok(None))
            .expect("verifies");
        assert_eq!(row.value_routing_ceiling_atoms, 500_000);
    }

    #[test]
    fn a_validity_rollup_with_external_da_keeps_two_verdicts_apart() {
        let parent_key = DomainKey([0xBB; 32]);
        let da_key = DomainKey([0xCC; 32]);
        let program = [0x99; 32];
        let blob = [0x5A; 32];
        let (l1_root, code_hash, account, storage) = l1_fixture(
            CONTRACT,
            b"VALIDITY_VERIFIER",
            &[
                (ROOT_SLOT, [0x88; 32]),
                (HEIGHT_SLOT, u64_word(900)),
                (MODEL_SLOT, program),
                (DATA_SLOT, blob),
            ],
        );
        let spec = RollupDomainSpec {
            rollup_network: "zk-rollup".to_string(),
            parent_domain: parent_key,
            l1_rollup_contract: CONTRACT,
            expected_code_hash: Some(code_hash),
            state_root_slot: ROOT_SLOT,
            batch_height_slot: HEIGHT_SLOT,
            proof_model: RollupProofModel::ValidityProof {
                verifier_program_commitment: program,
                program_commitment_slot: Some(MODEL_SLOT),
            },
            da_binding: RollupDaBinding::ExternalDaDomain {
                da_domain: da_key,
                min_samples: 16,
                data_commitment_slot: DATA_SLOT,
            },
        };
        spec.validate().expect("valid spec");
        let sub = RollupStateProofSubmission {
            data_commitment_proof: storage.clone(),
            da_height: Some(4_200),
            ..submission(&spec, account, &storage, true)
        };
        let l1 = parent(parent_key, l1_root, None);
        let da = |root: [u8; 32], samples: u16| {
            Ok(Some(ExternalDaSnapshot {
                da_domain: da_key,
                da_height: 4_200,
                data_root: root,
                attested_min_samples: samples,
                da_guarantee: parent_guarantee(),
            }))
        };

        let missing = verify_rollup_state_proof(&spec, 100_000, &l1, &sub, Err("none".into()))
            .expect("finality does not wait for DA");
        assert!(missing.finality_verdict.is_established());
        assert!(!missing.da_verdict.is_established());
        assert_eq!(missing.value_routing_ceiling_atoms, 0);
        assert_eq!(missing.verdict_summary(), "finality=established|da=pending");

        // An attestation of another blob says nothing about this batch.
        let foreign = verify_rollup_state_proof(&spec, 100_000, &l1, &sub, da([0x5B; 32], 16))
            .expect("verifies");
        assert!(!foreign.da_verdict.is_established());
        // Too few samples is not availability either.
        let thin =
            verify_rollup_state_proof(&spec, 100_000, &l1, &sub, da(blob, 8)).expect("verifies");
        assert!(!thin.da_verdict.is_established());

        let both =
            verify_rollup_state_proof(&spec, 100_000, &l1, &sub, da(blob, 16)).expect("verifies");
        assert!(both.both_established());
        assert_eq!(both.verdict_summary(), "finality=established|da=sampled");
        assert_eq!(both.value_routing_ceiling_atoms, 100_000);
        assert_eq!(
            both.composed_finality.reversibility,
            FinalityReversibility::DeterministicQuorum,
            "a validity proof cannot lift its parent's reversibility"
        );

        // A contract running another verifier program is refused.
        let mut other_program = spec;
        other_program.proof_model = RollupProofModel::ValidityProof {
            verifier_program_commitment: [0x98; 32],
            program_commitment_slot: Some(MODEL_SLOT),
        };
        let other_sub = RollupStateProofSubmission {
            rollup_domain: other_program.domain_key(),
            ..sub
        };
        assert_eq!(
            verify_rollup_state_proof(&other_program, 1, &l1, &other_sub, da(blob, 16)),
            Err(RollupVerifyError::ProgramCommitmentMismatch)
        );
    }

    #[test]
    fn a_multiprover_root_needs_its_quorum_and_an_established_root_cannot_be_replaced() {
        let parent_key = DomainKey([0xDD; 32]);
        let spec_for = |code_hash| RollupDomainSpec {
            rollup_network: "multi-rollup".to_string(),
            parent_domain: parent_key,
            l1_rollup_contract: CONTRACT,
            expected_code_hash: Some(code_hash),
            state_root_slot: ROOT_SLOT,
            batch_height_slot: HEIGHT_SLOT,
            proof_model: RollupProofModel::MultiProver {
                required_provers: 2,
                total_provers: 3,
                attestation_bitmap_slot: MODEL_SLOT,
            },
            da_binding: RollupDaBinding::ParentL1,
        };
        let row_for = |bitmap: u64, root: [u8; 32]| {
            let (l1_root, code_hash, account, storage) = l1_fixture(
                CONTRACT,
                b"MULTI_PROVER",
                &[
                    (ROOT_SLOT, root),
                    (HEIGHT_SLOT, u64_word(50)),
                    (MODEL_SLOT, u64_word(bitmap)),
                ],
            );
            let spec = spec_for(code_hash);
            let sub = submission(&spec, account, &storage, true);
            (
                spec.clone(),
                verify_rollup_state_proof(
                    &spec,
                    80_000,
                    &parent(parent_key, l1_root, None),
                    &sub,
                    Ok(None),
                ),
            )
        };

        let (spec, pending) = row_for(0b001, [0xAB; 32]);
        let pending = pending.expect("one prover verifies as pending");
        assert_eq!(
            pending.finality_verdict,
            RollupFinalityVerdict::PendingMultiProverQuorum {
                attested: 1,
                required: 2
            }
        );
        assert_eq!(pending.value_routing_ceiling_atoms, 0);
        let (_, quorum) = row_for(0b101, [0xAB; 32]);
        let quorum = quorum.expect("two provers verify");
        assert!(quorum.both_established());
        // A bit above total_provers is not a prover.
        let (_, stray) = row_for(0b1001, [0xAB; 32]);
        assert_eq!(stray, Err(RollupVerifyError::InvalidMultiProverBitmap));

        let mut entry = RollupDomainEntry {
            spec,
            economics: DomainEconomics::default(),
            bond_atoms: 1,
            poster: Address::from([1u8; 32]),
            latest_established_l2_height: None,
            rows_by_l2_height: BTreeMap::new(),
        };
        let pending_row = pending.clone();
        entry.record_verified_row(pending).expect("pending row");
        assert!(!entry.has_established_row());
        entry
            .record_verified_row(quorum.clone())
            .expect("a pending row may be replaced");
        // The same root proven at an older parent block, or without its data
        // attestation, is a weaker row. It takes nothing from the one that
        // stands.
        let standing = entry.clone();
        let (_, weaker) = row_for(0b001, [0xAB; 32]);
        assert!(entry
            .record_verified_row(weaker.expect("one prover"))
            .is_err());
        assert_eq!(entry, standing);
        // A later batch that still waits leaves the rollup proven.
        let mut later = pending_row;
        later.l2_height = 51;
        let mut ahead = entry.clone();
        ahead.record_verified_row(later).expect("a later batch");
        assert!(ahead.has_established_row());
        let mut conflict = quorum.clone();
        conflict.state_root = [0xFE; 32];
        assert_eq!(
            entry.record_verified_row(conflict),
            Err(RollupVerifyError::ConflictingStateRootAtSameHeight { l2_height: 50 })
        );
        let mut regressed = quorum;
        regressed.l2_height = 49;
        assert_eq!(
            entry.record_verified_row(regressed),
            Err(RollupVerifyError::L2HeightRegression {
                submitted: 49,
                established: 50
            })
        );
    }

    #[test]
    fn a_spec_that_overlaps_slots_or_declares_a_short_window_is_refused() {
        let parent_key = DomainKey([0xEE; 32]);
        let spec = optimistic_spec(parent_key, [0x11; 32]);
        let mut short = spec.clone();
        short.proof_model = RollupProofModel::OptimisticFaultProof {
            proposal_timestamp_slot: MODEL_SLOT,
            challenge_window_secs: MIN_ROLLUP_CHALLENGE_WINDOW_SECS - 1,
        };
        assert!(matches!(
            short.validate(),
            Err(RollupVerifyError::ChallengeWindowTooShort { .. })
        ));
        let mut overlap = spec.clone();
        overlap.da_binding = RollupDaBinding::ExternalDaDomain {
            da_domain: DomainKey([0x12; 32]),
            min_samples: 4,
            data_commitment_slot: ROOT_SLOT,
        };
        assert_eq!(
            overlap.validate(),
            Err(RollupVerifyError::DuplicateStorageSlots)
        );
        let mut self_da = spec.clone();
        self_da.da_binding = RollupDaBinding::ExternalDaDomain {
            da_domain: parent_key,
            min_samples: 4,
            data_commitment_slot: DATA_SLOT,
        };
        assert_eq!(self_da.validate(), Err(RollupVerifyError::InvalidDaBinding));
        let mut eoa = spec.clone();
        eoa.expected_code_hash = Some(mpt::keccak256(&[]));
        assert_eq!(eoa.validate(), Err(RollupVerifyError::EoaOrEmptyCodeHash));
        assert_ne!(spec.domain_key(), short.domain_key());
        assert_eq!(ethereum_slot_time("sepolia", 10), Some(1_655_733_720));
        assert_eq!(ethereum_slot_time("testnet", 10), None);
    }
}
