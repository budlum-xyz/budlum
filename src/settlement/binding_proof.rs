//! The binding proof envelope and proof-carrying transactions.
//!
//! A [`BindingProof`] binds one fact to the finality of its domain: the
//! fact (domain, height, kind, subject, value), the opening that descends
//! from a committed root to the value (scheme and bytes), the pointer to
//! the established commitment the root comes from, and, when the prover
//! archived the opening, the public B.U.D. object that keeps it. The hub
//! derives the fact's finality reference and guarantee itself; nothing in
//! the envelope is taken on the prover's word.
//!
//! Any transaction may carry up to [`MAX_PROOFS_PER_TX`] attachments
//! ([`ProofAttachment`]): a binding proof, or the 32-byte id of a fact the
//! Fact Ledger holds already. The executor checks them before the
//! transaction's own action ([`apply_attachments`]):
//!
//! * a binding proof is verified and its fact recorded, with the sender as
//!   the first prover; the sender pays the verification through the fee
//!   ([`attachment_fee`]);
//! * a fact id must name a live fact; the sender pays its usage fee, and
//!   `crate::settlement::registries::FACT_PROVER_SHARE_BPS` of it goes to
//!   the fact's first prover, the rest is burned.
//!
//! The action then reads the facts the transaction proved or named
//! (`AccountState::tx_facts`). A bridge mint consumes the fact of the lock
//! event it mints against: a value-creating fact is used once.
//!
//! The opening of a binding proof travels in the transaction and is bounded
//! by `MAX_OPENING_BYTES`. The proof archive is public B.U.D. content: the
//! object named by `archive` must be a live object whose content id is the
//! public content id of the opening bytes, so anyone can prove the fact
//! again once it expires from the ledger.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::consensus::universal_finality::FinalityGuarantee;
use crate::core::account::AccountState;
use crate::core::hash::hash_fields_bytes;
use crate::domain::types::DomainId;
use crate::settlement::registries::{Fact, FactId, FactKind};

/// Attachments one transaction may carry.
pub const MAX_PROOFS_PER_TX: usize = 4;

/// Bytes one opening may carry inline.
const MAX_OPENING_BYTES: usize = 64 * 1024;

/// This type is exposed for the tests in `src/tests/atomic_bundle.rs`.
///
/// How the opening descends from a committed root to the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpeningScheme {
    /// No descent: the value is the commitment's state root.
    CommitmentRoot,
    /// The hub's binary event tree: `(DomainEvent, MerkleProof)` against the
    /// committed event root.
    EventTree,
    /// An ICS-23 (IAVL) existence proof against the committed state root.
    Ics23,
    /// A hub checkpoint: the value is its recorded LDF certificate digest.
    HubCheckpoint,
}

impl OpeningScheme {
    const fn tag(self) -> u8 {
        match self {
            Self::CommitmentRoot => 1,
            Self::EventTree => 2,
            Self::Ics23 => 3,
            Self::HubCheckpoint => 4,
        }
    }
}

/// The opening: its scheme and bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    /// The scheme.
    pub scheme: OpeningScheme,
    /// The scheme's encoding of the opening.
    pub bytes: Vec<u8>,
}

/// This type is exposed for the tests in `src/tests/atomic_bundle.rs`.
///
/// The established commitment a fact rests on: its sequence at the fact's
/// height and its block hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentPointer {
    /// The commitment's sequence.
    pub sequence: u64,
    /// The committed block hash.
    pub block_hash: [u8; 32],
}

/// This type is exposed for the tests in `src/tests/atomic_bundle.rs`.
///
/// The binding proof envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingProof {
    /// The domain (0: the hub).
    pub domain: DomainId,
    /// The height the fact was established at.
    pub height: u64,
    /// What the fact is about.
    pub kind: FactKind,
    /// The subject.
    pub subject: [u8; 32],
    /// The value's hash.
    pub value_hash: [u8; 32],
    /// The opening.
    pub opening: Opening,
    /// The commitment the root comes from (zero for a hub checkpoint).
    pub commitment: CommitmentPointer,
    /// The public B.U.D. object that archives the opening. Serialized even
    /// when `None`: a proof-carrying transaction crosses the wire in
    /// `bincode`, which is not self describing.
    #[serde(default)]
    pub archive: Option<[u8; 32]>,
}

/// One attachment of a proof-carrying transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofAttachment {
    /// A fact the ledger holds, by id.
    Fact(FactId),
    /// A binding proof, verified and recorded by this transaction.
    Binding(Box<BindingProof>),
}

impl ProofAttachment {
    /// The 32 bytes the transaction's signing hash commits for this
    /// attachment.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Fact(id) => hash_fields_bytes(&[b"BDLM_PROOF_ATTACHMENT_V1", &[0], id]),
            Self::Binding(proof) => {
                hash_fields_bytes(&[b"BDLM_PROOF_ATTACHMENT_V1", &[1], &proof.digest()])
            }
        }
    }
}

/// The subject of a committed state root.
#[must_use]
fn state_root_subject() -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_FACT_SUBJECT_V1", b"state_root"])
}

/// The subject of the event at `index` of a domain block.
#[must_use]
pub fn event_subject(index: u32) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_FACT_SUBJECT_V1", b"event", &index.to_le_bytes()])
}

/// The subject of a storage slot `key`.
#[must_use]
pub fn slot_subject(key: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_FACT_SUBJECT_V1", b"slot", key])
}

/// The value hash of storage bytes.
#[must_use]
pub fn slot_value_hash(value: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_FACT_VALUE_V1", value])
}

impl BindingProof {
    /// The envelope's digest. The opening enters by its SHA-256, the digest
    /// of its public content id.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let opening: [u8; 32] = Sha256::digest(&self.opening.bytes).into();
        let archive = self.archive.map_or([0u8; 33], |a| {
            let mut tagged = [1u8; 33];
            for (slot, byte) in tagged.iter_mut().skip(1).zip(a) {
                *slot = byte;
            }
            tagged
        });
        hash_fields_bytes(&[
            b"BDLM_BINDING_PROOF_V1",
            &self.domain.to_le_bytes(),
            &self.height.to_le_bytes(),
            &[self.kind.tag()],
            &self.subject,
            &self.value_hash,
            &[self.opening.scheme.tag()],
            &opening,
            &self.commitment.sequence.to_le_bytes(),
            &self.commitment.block_hash,
            &archive,
        ])
    }

    /// Verify the envelope against the hub state and return the fact it
    /// establishes, with the finality reference and guarantee the hub
    /// derives.
    ///
    /// # Errors
    ///
    /// Why the envelope does not bind the fact.
    pub fn verify(&self, state: &AccountState) -> Result<Fact, String> {
        if self.opening.bytes.len() > MAX_OPENING_BYTES {
            return Err(format!(
                "the opening is {} bytes; at most {MAX_OPENING_BYTES} travel inline",
                self.opening.bytes.len()
            ));
        }
        self.check_archive(state)?;
        let (finality_ref, guarantee) = if self.kind == FactKind::HubCheckpoint {
            self.verify_hub_checkpoint(state)?
        } else {
            self.verify_domain_fact(state)?
        };
        Ok(Fact {
            domain: self.domain,
            height: self.height,
            kind: self.kind,
            subject: self.subject,
            value_hash: self.value_hash,
            finality_ref,
            guarantee,
        })
    }

    fn check_archive(&self, state: &AccountState) -> Result<(), String> {
        let Some(key) = self.archive else {
            return Ok(());
        };
        if self.opening.bytes.is_empty() {
            return Err("an empty opening has nothing to archive".into());
        }
        let entry = state.bud.object(&key).ok_or_else(|| {
            format!(
                "the proof archive {} is not a live object",
                hex::encode(key)
            )
        })?;
        let expected = crate::bud::content_id::ContentId::public(&self.opening.bytes);
        if entry.record.content_id != expected {
            return Err("the proof archive does not hold this opening as public content".into());
        }
        Ok(())
    }

    fn verify_hub_checkpoint(
        &self,
        state: &AccountState,
    ) -> Result<([u8; 32], FinalityGuarantee), String> {
        if self.domain != crate::consensus::universal_finality::co_finality::HUB_DOMAIN
            || self.opening.scheme != OpeningScheme::HubCheckpoint
            || !self.opening.bytes.is_empty()
        {
            return Err("a hub checkpoint fact names the hub and carries no opening bytes".into());
        }
        let ldf = &state.settlement.ldf;
        let certificate = ldf
            .certificates
            .get(&self.height)
            .ok_or_else(|| format!("no LDF certificate is recorded at {}", self.height))?;
        let hash = ldf
            .checkpoint_hashes
            .get(&self.height)
            .ok_or_else(|| format!("no checkpoint hash is recorded at {}", self.height))?;
        if *hash != self.subject || *certificate != self.value_hash {
            return Err("the checkpoint fact names another block or certificate".into());
        }
        Ok((*certificate, FinalityGuarantee::settlement_hub()))
    }

    fn verify_domain_fact(
        &self,
        state: &AccountState,
    ) -> Result<([u8; 32], FinalityGuarantee), String> {
        let domain = state
            .settlement
            .domains
            .get(self.domain)
            .ok_or_else(|| format!("unknown domain {}", self.domain))?;
        if !domain.is_active() {
            return Err(format!("domain {} is not active", self.domain));
        }
        if self.height > domain.last_committed_height {
            return Err(format!(
                "domain {} has not advanced to height {} (tip {})",
                self.domain, self.height, domain.last_committed_height
            ));
        }
        let commitment = state
            .settlement
            .commitments
            .get(self.domain, self.height, self.commitment.sequence)
            .ok_or_else(|| {
                format!(
                    "no established commitment of domain {} at height {} sequence {}",
                    self.domain, self.height, self.commitment.sequence
                )
            })?;
        if commitment.domain_block_hash != self.commitment.block_hash {
            return Err("the commitment pointer names another block".into());
        }
        let attestation = crate::settlement::domains::CommitmentAttestation::for_domain(domain);
        match (self.kind, self.opening.scheme) {
            (FactKind::StateRoot, OpeningScheme::CommitmentRoot) => {
                if !attestation.state_root {
                    return Err("the domain's finality does not attest its state root".into());
                }
                if !self.opening.bytes.is_empty()
                    || self.subject != state_root_subject()
                    || self.value_hash != commitment.state_root
                {
                    return Err("the state root fact does not match the commitment".into());
                }
            }
            (FactKind::Event, OpeningScheme::EventTree) => {
                if !attestation.event_root {
                    return Err("the domain's finality does not attest its event root".into());
                }
                let (event, proof): (
                    crate::cross_domain::DomainEvent,
                    crate::cross_domain::event_tree::MerkleProof,
                ) = decode(&self.opening.bytes)?;
                if event.domain_id != self.domain
                    || event.domain_height != self.height
                    || self.subject != event_subject(event.event_index)
                    || self.value_hash != event.leaf_hash()
                {
                    return Err("the event fact names another event".into());
                }
                crate::settlement::proof_verifier::SettlementProofVerifier::verify_event_against_commitment(
                    commitment, event, &proof,
                )
                .map_err(|e| format!("the event opening does not verify: {e:?}"))?;
            }
            (FactKind::StorageSlot, OpeningScheme::Ics23) => {
                if !attestation.state_root {
                    return Err("the domain's finality does not attest its state root".into());
                }
                let proof: crate::execution::coordinator::migration::non_evm::Ics23ExistenceProof =
                    decode(&self.opening.bytes)?;
                if self.subject != slot_subject(&proof.key)
                    || self.value_hash != slot_value_hash(&proof.value)
                {
                    return Err("the storage fact names another slot or value".into());
                }
                crate::execution::coordinator::migration::non_evm::verify_ics23_existence(
                    &proof,
                    &commitment.state_root,
                )
                .map_err(|e| format!("the storage opening does not verify: {e:?}"))?;
            }
            (kind, scheme) => {
                return Err(format!("a {kind:?} fact cannot be opened with {scheme:?}"));
            }
        }
        Ok((
            commitment.leaf_hash(),
            state.settlement.domain_guarantee(
                self.domain,
                self.height,
                FinalityGuarantee::for_domain(domain),
            ),
        ))
    }
}

/// Decode an opening. Trailing bytes are refused: the envelope digest hashes
/// the opening bytes, so bytes the decoder ignores would give one fact many
/// envelope digests.
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_OPENING_BYTES as u64)
        .deserialize(bytes)
        .map_err(|e| format!("the opening does not decode: {e}"))
}

/// This function is exposed for the tests in `src/tests/atomic_bundle.rs`.
///
/// Encode an opening the way [`BindingProof::verify`] decodes it.
///
/// # Errors
///
/// The value does not serialize.
pub fn encode_opening<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    bincode::serialize(value).map_err(|e| e.to_string())
}

/// The fee a transaction's attachments add to its required fee: one base
/// fee per binding proof plus one per started KiB of its opening. A fact id
/// adds nothing here; it pays its usage fee in [`apply_attachments`].
#[must_use]
pub fn attachment_fee(base_fee: u64, attachments: &[ProofAttachment]) -> u64 {
    attachments
        .iter()
        .map(|a| match a {
            ProofAttachment::Fact(_) => 0,
            ProofAttachment::Binding(proof) => {
                let kib =
                    u64::try_from(proof.opening.bytes.len().div_ceil(1024)).unwrap_or(u64::MAX);
                base_fee.saturating_mul(kib.saturating_add(1))
            }
        })
        .fold(0u64, u64::saturating_add)
}

/// Check and apply the attachments of `tx` before its action: verify and
/// record each binding proof (the sender is its first prover), charge the
/// usage fee of each named fact, and leave the ids in `state.tx_facts`.
///
/// # Errors
///
/// Too many attachments, a binding proof that does not verify or
/// contradicts a recorded fact, an unknown fact, or a balance that does not
/// cover a usage fee.
pub fn apply_attachments(
    state: &mut AccountState,
    tx: &crate::core::transaction::Transaction,
) -> Result<(), String> {
    state.tx_facts.clear();
    if tx.proofs.is_empty() {
        return Ok(());
    }
    if tx.proofs.len() > MAX_PROOFS_PER_TX {
        return Err(format!(
            "a transaction carries at most {MAX_PROOFS_PER_TX} proofs, this one {}",
            tx.proofs.len()
        ));
    }
    let height = state.current_block_height;
    for attachment in &tx.proofs {
        match attachment {
            ProofAttachment::Binding(proof) => {
                let fact = proof.verify(state)?;
                let id = fact.id();
                state
                    .settlement
                    .facts
                    .record(fact, tx.from, height, proof.archive)
                    .map_err(|e| e.to_string())?;
                state.tx_facts.insert(id);
            }
            ProofAttachment::Fact(id) => {
                let prover = state
                    .settlement
                    .usable_fact(id, height)
                    .map(|r| r.first_prover)
                    .map_err(|e| e.to_string())?;
                let fee = state.base_fee;
                if prover != tx.from && fee > 0 {
                    if state.spendable_balance(&tx.from) < fee.saturating_add(tx.fee) {
                        return Err("the balance does not cover the fact usage fee".into());
                    }
                    let sender = state.get_or_create(&tx.from);
                    sender.balance = sender
                        .balance
                        .checked_sub(fee)
                        .ok_or_else(|| "fact usage fee underflow".to_string())?;
                    // A fact the chain wrote itself (a deletion) has no
                    // prover to pay: its whole usage fee is burned.
                    let (to_prover, burned) = if prover == crate::core::address::Address::zero() {
                        (0, fee)
                    } else {
                        crate::settlement::registries::fact_usage_split(fee)
                    };
                    if to_prover > 0 {
                        state.try_add_balance(&prover, to_prover)?;
                    }
                    state.record_destroyed(u128::from(burned));
                }
                state.tx_facts.insert(*id);
            }
        }
    }
    Ok(())
}

/// The read view of one fact (`bud_getFact`).
#[must_use]
pub fn fact_json(state: &AccountState, id: &FactId) -> serde_json::Value {
    let height = state.current_block_height;
    let Some(record) = state.settlement.facts.get(id) else {
        return serde_json::json!({ "factId": format!("0x{}", hex::encode(id)), "fact": null });
    };
    let hex32 = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    // A deletion tells its holders when they may let the shares go.
    let releasable = (record.fact.kind == FactKind::Deletion)
        .then(|| crate::settlement::hub_gate::shares_releasable(state, record));
    serde_json::json!({
        "factId": hex32(id),
        "fact": {
            "domain": record.fact.domain,
            "height": record.fact.height,
            "kind": format!("{:?}", record.fact.kind),
            "subject": hex32(&record.fact.subject),
            "valueHash": hex32(&record.fact.value_hash),
            "finalityRef": hex32(&record.fact.finality_ref),
            "guarantee": record.fact.guarantee.label(),
        },
        "firstProver": hex32(&record.first_prover.0),
        "verifiedAt": record.verified_at,
        "expiresAt": record.verified_at.saturating_add(crate::settlement::registries::FACT_TTL_BLOCKS),
        "live": record.live_at(height),
        "frozen": state.settlement.domain_frozen(record.fact.domain),
        "final": state.settlement.fact_final(record),
        "dataAvailability": record.fact.guarantee.data_availability,
        "sharesReleasable": releasable,
        "consumed": record.consumed,
        "archive": record.archive.as_ref().map(hex32),
    })
}

/// The fact of a bridge lock event: the id its mint consumes.
#[must_use]
pub fn lock_event_fact_id(domain: DomainId, height: u64, event_index: u32) -> FactId {
    crate::settlement::registries::fact_id(
        domain,
        FactKind::Event,
        &event_subject(event_index),
        height,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::address::Address;
    use crate::cross_domain::{DomainEvent, DomainEventKind, DomainEventTree};
    use crate::domain::plugin::default_domain;
    use crate::domain::types::{ConsensusKind, DomainCommitment};

    const DEV: u64 = 45_262;
    const DOMAIN: u32 = 7;

    fn event(index: u32) -> DomainEvent {
        DomainEvent {
            domain_id: DOMAIN,
            domain_height: 3,
            event_index: index,
            kind: DomainEventKind::Custom(b"note".to_vec()),
            emitter: Address::from([4u8; 32]),
            message: None,
            payload_hash: [index as u8; 32],
        }
    }

    /// A hub state with a `PoA` domain whose commitment at height 3 commits
    /// the event root of two events.
    fn hub() -> (AccountState, DomainEventTree, DomainCommitment) {
        let mut state = AccountState::new();
        let domain = default_domain(DOMAIN, ConsensusKind::PoA, DEV, "poa-authority-quorum", 1);
        state.settlement.domains.register(domain).unwrap();
        let mut tree = DomainEventTree::default();
        tree.push(event(0));
        tree.push(event(1));
        let commitment = DomainCommitment {
            domain_id: DOMAIN,
            domain_height: 3,
            domain_block_hash: [9; 32],
            parent_domain_block_hash: [8; 32],
            state_root: [5; 32],
            tx_root: [6; 32],
            event_root: tree.root(),
            finality_proof_hash: [1; 32],
            consensus_kind: ConsensusKind::PoA,
            validator_set_hash: [0; 32],
            timestamp_ms: 1,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        state
            .settlement
            .commitments
            .insert(commitment.clone())
            .unwrap();
        state
            .settlement
            .domains
            .get_mut(DOMAIN)
            .unwrap()
            .last_committed_height = 3;
        state.current_block_height = 50;
        (state, tree, commitment)
    }

    fn event_proof(tree: &DomainEventTree, index: u32) -> BindingProof {
        let e = event(index);
        let proof = tree.proof(index as usize).unwrap();
        BindingProof {
            domain: DOMAIN,
            height: 3,
            kind: FactKind::Event,
            subject: event_subject(index),
            value_hash: e.leaf_hash(),
            opening: Opening {
                scheme: OpeningScheme::EventTree,
                bytes: encode_opening(&(e, proof)).unwrap(),
            },
            commitment: CommitmentPointer {
                sequence: 1,
                block_hash: [9; 32],
            },
            archive: None,
        }
    }

    #[test]
    fn an_event_and_a_state_root_bind_to_the_commitment() {
        let (state, tree, commitment) = hub();
        let fact = event_proof(&tree, 1).verify(&state).unwrap();
        assert_eq!(fact.finality_ref, commitment.leaf_hash());
        assert_eq!(fact.id(), lock_event_fact_id(DOMAIN, 3, 1));

        let root = BindingProof {
            kind: FactKind::StateRoot,
            subject: state_root_subject(),
            value_hash: [5; 32],
            opening: Opening {
                scheme: OpeningScheme::CommitmentRoot,
                bytes: Vec::new(),
            },
            ..event_proof(&tree, 0)
        };
        assert!(root.verify(&state).is_ok());
    }

    #[test]
    fn a_wrong_value_block_or_scheme_is_refused() {
        let (state, tree, _) = hub();
        let mut wrong_value = event_proof(&tree, 1);
        wrong_value.value_hash = [0; 32];
        assert!(wrong_value.verify(&state).is_err());

        let mut wrong_block = event_proof(&tree, 1);
        wrong_block.commitment.block_hash = [1; 32];
        assert!(wrong_block.verify(&state).is_err());

        let mut wrong_scheme = event_proof(&tree, 1);
        wrong_scheme.opening.scheme = OpeningScheme::Ics23;
        assert!(wrong_scheme.verify(&state).is_err());

        let mut ahead = event_proof(&tree, 1);
        ahead.height = 4;
        assert!(ahead.verify(&state).is_err());

        let mut archived = event_proof(&tree, 1);
        archived.archive = Some([3; 32]);
        assert!(archived.verify(&state).is_err());
    }

    /// A proof-carrying transfer pays for its proofs at admission.
    ///
    /// Any transaction type may carry binding proofs, and the executor
    /// verifies and records each one before the action. The admission rule
    /// priced a transfer with the transfer formula alone, so a transfer could
    /// carry `MAX_PROOFS_PER_TX` binding proofs and be admitted for the floor
    /// of a bare transfer, while `required_fee`, the figure `bud_estimateGas`
    /// answers with, asked for the attachment fee on top.
    #[test]
    fn a_transfer_pays_for_its_binding_proofs_at_admission() {
        let (mut state, tree, _) = hub();
        state.base_fee = 10;
        let keypair = crate::crypto::primitives::KeyPair::generate().unwrap();
        let sender = Address::from(keypair.public_key_bytes());
        state.add_balance(&sender, 1_000_000);
        let signed = |fee: u64| {
            let mut tx = crate::core::transaction::Transaction::new_with_chain_id(
                sender,
                Address::from([0x33; 32]),
                1,
                fee,
                0,
                Vec::new(),
                DEV,
                crate::core::transaction::TransactionType::Transfer,
            );
            tx.proofs = vec![ProofAttachment::Binding(Box::new(event_proof(&tree, 1)))];
            tx.sign(&keypair);
            tx
        };
        let floor = state.required_fee(&signed(0));
        let bare = state
            .registry
            .params()
            .required_transfer_fee(1, state.base_fee);
        assert_eq!(
            floor,
            bare + attachment_fee(state.base_fee, &signed(0).proofs),
            "the floor of a proof-carrying transfer is the transfer fee plus the attachments"
        );
        assert!(
            state.validate_transaction(&signed(floor - 1)).is_err(),
            "a transfer that does not pay for its proofs must be refused"
        );
        let at_floor = state.validate_transaction(&signed(floor));
        assert!(at_floor.is_ok(), "{at_floor:?}");
    }

    #[test]
    fn an_opening_with_trailing_bytes_is_refused() {
        let (state, tree, _) = hub();
        let honest = event_proof(&tree, 1);
        assert!(honest.verify(&state).is_ok());
        let mut padded = honest.clone();
        padded.opening.bytes.push(0);
        assert_ne!(padded.digest(), honest.digest());
        let err = padded.verify(&state).unwrap_err();
        assert!(err.contains("does not decode"), "{err}");
    }

    #[test]
    fn a_fact_is_recorded_once_used_by_id_and_pays_its_prover() {
        let (mut state, tree, _) = hub();
        let prover = Address::from([0x11; 32]);
        let user = Address::from([0x22; 32]);
        state.base_fee = 10;
        state.add_balance(&user, 1_000);
        let mut first = crate::core::transaction::Transaction::new_with_chain_id(
            prover,
            Address::zero(),
            0,
            1,
            0,
            Vec::new(),
            DEV,
            crate::core::transaction::TransactionType::Transfer,
        );
        first.proofs = vec![ProofAttachment::Binding(Box::new(event_proof(&tree, 1)))];
        apply_attachments(&mut state, &first).unwrap();
        let id = lock_event_fact_id(DOMAIN, 3, 1);
        assert!(state.tx_facts.contains(&id));
        assert_eq!(
            state.settlement.facts.get(&id).unwrap().first_prover,
            prover
        );
        assert_eq!(attachment_fee(10, &first.proofs) % 10, 0);

        let mut second = first.clone();
        second.from = user;
        second.proofs = vec![ProofAttachment::Fact(id)];
        apply_attachments(&mut state, &second).unwrap();
        let (to_prover, _) = crate::settlement::registries::fact_usage_split(10);
        assert_eq!(state.get_balance(&prover), to_prover);
        assert_eq!(state.get_balance(&user), 1_000 - 10);

        // Single use, then expiry.
        state.settlement.facts.consume(&id, 50).unwrap();
        assert!(state.settlement.facts.consume(&id, 50).is_err());
        let later = 50 + crate::settlement::registries::FACT_TTL_BLOCKS;
        assert!(state.settlement.facts.live(&id, later).is_none());
        assert_eq!(state.settlement.facts.expire(later), 1);
        state.current_block_height = later;
        assert!(apply_attachments(&mut state, &second).is_err());
    }

    #[test]
    fn an_expired_consumed_fact_cannot_be_recorded_and_consumed_again() {
        let (state, tree, _) = hub();
        let fact = event_proof(&tree, 1).verify(&state).unwrap();
        let id = fact.id();
        let who = Address::from([1; 32]);
        let mut ledger = crate::settlement::registries::FactLedger::default();
        let empty_root = ledger.root();
        assert_eq!(ledger.record(fact.clone(), who, 50, None), Ok(true));
        ledger.consume(&id, 50).unwrap();
        let later = 50 + crate::settlement::registries::FACT_TTL_BLOCKS;

        // Expired but not swept yet: proving it again must not reopen it.
        assert!(ledger.record(fact.clone(), who, later, None).is_err());
        assert!(ledger.consume(&id, later).is_err());

        // Swept: the record is gone, the spend is not.
        assert_eq!(ledger.expire(later), 1);
        assert!(ledger.get(&id).is_none());
        assert!(!ledger.is_empty());
        assert_ne!(ledger.root(), empty_root);
        assert!(ledger.record(fact.clone(), who, later + 1, None).is_err());
        assert!(ledger.consume(&id, later + 1).is_err());

        // An unconsumed fact that expires may still be proven again.
        let mut fresh = crate::settlement::registries::FactLedger::default();
        assert_eq!(fresh.record(fact.clone(), who, 50, None), Ok(true));
        assert_eq!(fresh.expire(later), 1);
        assert!(fresh.is_empty());
        assert_eq!(fresh.root(), empty_root);
        assert_eq!(fresh.record(fact, who, later, None), Ok(true));
    }

    #[test]
    fn a_contradicting_value_for_a_live_fact_is_refused() {
        let (mut state, tree, _) = hub();
        let fact = event_proof(&tree, 1).verify(&state).unwrap();
        let who = Address::from([1; 32]);
        assert_eq!(
            state.settlement.facts.record(fact.clone(), who, 50, None),
            Ok(true)
        );
        assert_eq!(
            state.settlement.facts.record(fact.clone(), who, 51, None),
            Ok(false)
        );
        let mut other = fact;
        other.value_hash = [7; 32];
        assert!(state.settlement.facts.record(other, who, 52, None).is_err());
    }
}
