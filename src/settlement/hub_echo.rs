//! The hub side of an echo: a domain's own finality over an LDF checkpoint.
//!
//! An in-tree echo domain writes [`HubEcho`](crate::domain::types::HubEcho) into its next block after it
//! verified the checkpoint's LDF certificate itself. The block reaches the
//! hub as a [`DomainCommitment`] whose finality proof the hub already checks
//! with the domain's adapter. When that commitment advances the domain, the
//! hub opens the echo from the certified block hash
//! ([`crate::domain::types::EchoOpening`]), checks it against its own LDF
//! window and the eligibility rules ([`check_echo`]) and records an
//! [`EchoAttestation`]: the checkpoint's grade rises, its finality does not
//! change. An echo that names another certificate or another block for a
//! checkpoint the hub recorded is a contradiction: the domain is frozen and
//! all its echoes leave the window. A work domain that carries no value has no
//! signer who answers for what a block says, so there the contradicting echo
//! only does not count (`crate::settlement::domains::rival_freezes`).
//!
//! An external chain may echo too, on request: whoever wants the echo pays
//! the chain's fee to write it, into an EVM echo contract, a Bitcoin
//! `OP_RETURN` output or a Cosmos module key, and the opening descends from
//! the state or transaction root the chain's finality attests
//! (`open_echo`). The external chain does not check what is written, so an
//! external echo that names another certificate is simply not counted; only
//! a domain that checked the echo under its own rules is frozen for it.

use std::collections::BTreeMap;

use crate::consensus::ldf::echo::{check_echo, EchoAttestation, EchoContext, EchoDomain};
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::universal_finality::{FinalityFamily, FinalityGuarantee};
use crate::core::account::AccountState;
use crate::domain::finality_adapter::{hash_finality_proof, FinalityProof};
use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainCommitment, EchoOpening};
use crate::settlement::domains::CommitmentAttestation;

/// The tag that opens the data of a Bitcoin echo output, before the digest.
pub(crate) const BITCOIN_ECHO_TAG: &[u8; 8] = b"BDLMECHO";

/// The module state key prefix of a Cosmos echo.
const ICS23_ECHO_KEY_PREFIX: &[u8] = b"hub_echo/";

/// What became of the echo a commitment carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoOutcome {
    /// The commitment carries no echo.
    NoEcho,
    /// The echo was recorded; the attestation digest.
    Recorded([u8; 32]),
    /// The echo does not count (and changes nothing); why.
    NotCounted(String),
    /// The echo contradicts the hub's LDF window; the domain was frozen.
    Frozen,
}

/// The signer weights the proof names (its registered set: the proof was
/// verified against the domain's `validator_set_hash`). Empty for a work
/// domain and for a proof that names no set.
fn proof_signers(proof: &FinalityProof) -> BTreeMap<[u8; 32], u128> {
    match proof {
        FinalityProof::PoS {
            validator_snapshot, ..
        }
        | FinalityProof::PoSPq {
            validator_snapshot, ..
        }
        | FinalityProof::Bft {
            validator_snapshot, ..
        }
        | FinalityProof::BftPq {
            validator_snapshot, ..
        } => validator_snapshot
            .validators
            .iter()
            .map(|v| (v.address.0, u128::from(v.stake)))
            .collect(),
        FinalityProof::PoA { authorities, .. } => {
            authorities.iter().map(|a| (a.0, 1u128)).collect()
        }
        FinalityProof::PoAPq { authorities, .. } => {
            authorities.iter().map(|a| (a.authority.0, 1u128)).collect()
        }
        _ => BTreeMap::new(),
    }
}

/// Confirmations a work proof carries above its target block.
fn confirmations(proof: &FinalityProof) -> u64 {
    match proof {
        FinalityProof::PoWHeaderChain { headers } => {
            u64::try_from(headers.len().saturating_sub(1)).unwrap_or(u64::MAX)
        }
        FinalityProof::BitcoinSpv { headers } => {
            u64::try_from(headers.len().saturating_sub(1)).unwrap_or(u64::MAX)
        }
        _ => 0,
    }
}

/// Whether domain `id` may raise a checkpoint's grade with its echo.
///
/// The grade is what a high-value exit waits for (`final_dual_family`), so
/// the domains behind it have to be ones nobody can create for the price of
/// a registration. Any account registers a domain in a block for the
/// operator bond, picks its own signer keys (a fresh set intersects no lane
/// and no counted domain, so it would be an independence group of its own)
/// or, for a work domain, its own difficulty floor. An echo from such a
/// domain would buy the grade instead of earning it. The echo domains are
/// therefore the ones the hub's genesis seeds: the canonical ids, which a
/// block never registers (`RegisterDomain` refuses them) and the launch
/// genesis fills with its `PoW`, BFT and `PoA` echo domains.
#[must_use]
pub const fn is_genesis_echo_domain(id: u32) -> bool {
    crate::core::transaction::ExternalChain::from_domain_id(id).is_some()
}

/// The echo domain record of `domain` as the eligibility rules read it. A
/// domain of the hub's own kind runs the hub's engine (the in-tree `PoS`
/// domain shares it) and is never an echo domain.
fn echo_domain(domain: &ConsensusDomain, proof: &FinalityProof) -> EchoDomain {
    EchoDomain {
        domain_id: domain.id,
        family: FinalityFamily::derive(&domain.kind),
        adapter: domain.finality_adapter.clone(),
        signers: proof_signers(proof),
        shares_hub_engine: domain.kind == ConsensusKind::PoS,
    }
}

/// Take the echo `commitment` carries, after the commitment advanced its
/// domain under `proof`.
#[must_use]
pub fn record_commitment_echo(
    state: &mut AccountState,
    chain_id: u64,
    commitment: &DomainCommitment,
    proof: &FinalityProof,
) -> EchoOutcome {
    let Some(echo) = commitment.hub_echo else {
        return EchoOutcome::NoEcho;
    };
    let Some(domain) = state.settlement.domains.get(commitment.domain_id).cloned() else {
        return EchoOutcome::NotCounted("unknown domain".into());
    };
    if !domain.is_active() {
        return EchoOutcome::NotCounted("the domain is not active".into());
    }
    if !is_genesis_echo_domain(domain.id) {
        return EchoOutcome::NotCounted(
            "only a domain the hub's genesis seeded echoes; a domain registered in a block does not"
                .into(),
        );
    }
    let Some(opening) = commitment.echo_opening.as_ref() else {
        return EchoOutcome::NotCounted("the echo carries no opening".into());
    };
    let attests = CommitmentAttestation::for_proof(&domain, proof);
    if echo.hub_chain_id != chain_id {
        return EchoOutcome::NotCounted("the echo names another hub chain".into());
    }
    match open_echo(
        opening,
        &domain,
        commitment,
        echo.checkpoint_height,
        &attests,
    ) {
        Ok(opened) if opened == echo.digest() => {}
        Ok(_) => return EchoOutcome::NotCounted("the opening reads another echo".into()),
        Err(why) => return EchoOutcome::NotCounted(why),
    }
    let ldf = &state.settlement.ldf;
    let recorded = ldf.certificates.get(&echo.checkpoint_height).copied();
    if let Some(digest) = recorded {
        let hash = ldf.checkpoint_hashes.get(&echo.checkpoint_height);
        if digest != echo.certificate_digest || hash.is_some_and(|h| *h != echo.checkpoint_hash) {
            if !opening.checked_by_domain() {
                return EchoOutcome::NotCounted(
                    "the external echo names another certificate or block than the hub recorded"
                        .into(),
                );
            }
            if !crate::settlement::domains::rival_freezes(&domain) {
                return EchoOutcome::NotCounted(
                    "a mined block names another certificate or block than the hub recorded".into(),
                );
            }
            let reason = format!(
                "domain {} echoed checkpoint {} with another certificate or block than the hub recorded",
                domain.id, echo.checkpoint_height
            );
            let _ = crate::settlement::domains::freeze_domain(state, domain.id, reason);
            return EchoOutcome::Frozen;
        }
    }
    let params = LdfParams::for_chain(chain_id);
    let height = state.current_block_height;
    let interval = params.checkpoint_blocks.max(1);
    let current_checkpoint = height - height % interval;
    let candidate = echo_domain(&domain, proof);
    let lane_a = ldf.lane_a.weights();
    let lane_b = ldf.committee.weights();
    // Every echo already counted for this checkpoint, of every family: signer
    // sets that intersect are one independence group whatever kind of
    // consensus they run, so a second family label does not buy a second
    // confirmation.
    let counted_domains = ldf.counted_echo_domains(echo.checkpoint_height);
    let counted: Vec<&EchoDomain> = counted_domains.iter().collect();
    let ctx = EchoContext {
        lane_a: &lane_a,
        lane_b: &lane_b,
        counted: &counted,
        current_checkpoint,
        recorded_certificate: recorded,
        params: &params,
    };
    let finality_digest = match hash_finality_proof(proof) {
        Ok(digest) => digest,
        Err(e) => return EchoOutcome::NotCounted(format!("the proof does not encode: {e}")),
    };
    let att = EchoAttestation {
        checkpoint: echo.checkpoint_height,
        checkpoint_hash: echo.checkpoint_hash,
        certificate_digest: echo.certificate_digest,
        domain_id: domain.id,
        family: candidate.family,
        domain_height: commitment.domain_height,
        commitment_digest: commitment.leaf_hash(),
        domain_finality_digest: finality_digest,
        confirmations: confirmations(proof),
        guarantee: FinalityGuarantee::for_proof(&domain, proof),
    };
    if let Err(refusal) = check_echo(&att, &candidate, &ctx) {
        return EchoOutcome::NotCounted(format!("{refusal:?}"));
    }
    let digest = att.digest();
    state
        .settlement
        .ldf
        .record_echo_attestation(&att, &candidate.signers);
    EchoOutcome::Recorded(digest)
}

/// The echo digest `opening` reads out of `commitment` for the checkpoint
/// at `checkpoint_height`. `attests` is what the domain's finality proof
/// binds: a header opening needs the proof to certify the header's hash, an
/// EVM or Cosmos opening the state root, a Bitcoin opening the transaction
/// root.
///
/// # Errors
///
/// Why the opening does not read an echo out of the commitment.
fn open_echo(
    opening: &EchoOpening,
    domain: &ConsensusDomain,
    commitment: &DomainCommitment,
    checkpoint_height: u64,
    attests: &CommitmentAttestation,
) -> Result<[u8; 32], String> {
    match opening {
        EchoOpening::BlockHeader(_) | EchoOpening::PowHeader(_) => {
            if !attests.hub_echo {
                return Err("the domain's proof binds no hub echo".into());
            }
            opening
                .open(
                    domain,
                    commitment.domain_height,
                    &commitment.domain_block_hash,
                )
                .ok_or_else(|| "the echo does not open from the certified block hash".into())
        }
        EchoOpening::EvmStorage {
            contract,
            account_proof,
            storage_proof,
        } => {
            if !attests.state_root {
                return Err("the domain's proof does not attest its state root".into());
            }
            let account = crate::cross_domain::evm::account_proof::verify_account(
                account_proof,
                &commitment.state_root,
                contract,
            )
            .map_err(|e| format!("the echo contract does not open: {e}"))?;
            crate::cross_domain::evm::account_proof::verify_storage(
                storage_proof,
                &account.storage_root,
                &evm_echo_slot(checkpoint_height),
            )
            .map_err(|e| format!("the echo slot does not open: {e}"))?
            .ok_or_else(|| "the echo contract holds no echo for the checkpoint".into())
        }
        EchoOpening::BitcoinOutput {
            stripped_tx,
            tx_index,
            branch,
        } => {
            if !attests.tx_root {
                return Err("the domain's proof does not attest its transaction root".into());
            }
            crate::cross_domain::external::bitcoin_spv::verify_spv_raw_tx_inclusion(
                stripped_tx,
                &commitment.tx_root,
                *tx_index,
                branch,
                *tx_index == 0,
            )
            .map_err(|e| format!("the echo transaction is not in the block: {e}"))?;
            op_return_data(stripped_tx)?
                .into_iter()
                .find_map(bitcoin_echo_digest)
                .ok_or_else(|| "the transaction carries no echo output".into())
        }
        EchoOpening::Ics23(proof) => {
            if !attests.state_root {
                return Err("the domain's proof does not attest its state root".into());
            }
            if proof.key != ics23_echo_key(checkpoint_height) {
                return Err("the proof opens another key than the checkpoint's echo".into());
            }
            let digest: [u8; 32] = proof
                .value
                .as_slice()
                .try_into()
                .map_err(|_| "an echo value is 32 bytes".to_string())?;
            crate::execution::coordinator::migration::non_evm::verify_ics23_existence(
                proof,
                &commitment.state_root,
            )
            .map_err(|e| format!("the echo key does not open: {e}"))?;
            Ok(digest)
        }
    }
}

/// The storage slot of `echoes[checkpoint_height]` in the echo contract: a
/// Solidity `mapping(uint256 => bytes32)` at slot 0, so
/// `keccak256(abi.encode(checkpoint_height, 0))`.
#[must_use]
pub(crate) fn evm_echo_slot(checkpoint_height: u64) -> [u8; 32] {
    let mut preimage = vec![0u8; 24];
    preimage.extend_from_slice(&checkpoint_height.to_be_bytes());
    preimage.extend_from_slice(&[0u8; 32]);
    crate::cross_domain::evm::mpt::keccak256(&preimage)
}

/// The Cosmos module state key of the echo for `checkpoint_height`.
#[must_use]
pub(crate) fn ics23_echo_key(checkpoint_height: u64) -> Vec<u8> {
    let mut key = ICS23_ECHO_KEY_PREFIX.to_vec();
    key.extend_from_slice(&checkpoint_height.to_be_bytes());
    key
}

/// The digest of a Bitcoin echo output's data: the tag, then 32 bytes.
fn bitcoin_echo_digest(data: &[u8]) -> Option<[u8; 32]> {
    data.strip_prefix(BITCOIN_ECHO_TAG.as_slice())?
        .try_into()
        .ok()
}

/// A cursor over a stripped Bitcoin transaction.
struct TxReader<'a> {
    rest: &'a [u8],
}

impl<'a> TxReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.rest.len() {
            return Err("the transaction ends early".into());
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, String> {
        let (first, tail) = self
            .rest
            .split_first()
            .ok_or_else(|| "the transaction ends early".to_string())?;
        self.rest = tail;
        Ok(*first)
    }

    /// A Bitcoin compact size.
    fn count(&mut self) -> Result<usize, String> {
        let value = match self.byte()? {
            0xfd => u64::from(u16::from_le_bytes(fixed(self.take(2)?)?)),
            0xfe => u64::from(u32::from_le_bytes(fixed(self.take(4)?)?)),
            0xff => u64::from_le_bytes(fixed(self.take(8)?)?),
            small => u64::from(small),
        };
        usize::try_from(value).map_err(|_| "a count does not fit".to_string())
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| "a field has the wrong width".to_string())
}

/// The pushed data of every output script `OP_RETURN <push of 1 to 75
/// bytes>` of a stripped (witness-free) transaction.
fn op_return_data(tx: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut reader = TxReader { rest: tx };
    reader.take(4)?;
    let inputs = reader.count()?;
    if inputs == 0 {
        return Err("a stripped transaction has at least one input".into());
    }
    for _ in 0..inputs {
        reader.take(36)?;
        let script = reader.count()?;
        reader.take(script)?;
        reader.take(4)?;
    }
    let outputs = reader.count()?;
    let mut data = Vec::new();
    for _ in 0..outputs {
        reader.take(8)?;
        let len = reader.count()?;
        let script = reader.take(len)?;
        if let Some((&0x6a, pushed)) = script.split_first() {
            if let Some((push, payload)) = pushed.split_first() {
                if (1..=75).contains(push) && usize::from(*push) == payload.len() {
                    data.push(payload);
                }
            }
        }
    }
    reader.take(4)?;
    if !reader.rest.is_empty() {
        return Err("the transaction has trailing bytes".into());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::universal_finality::FinalityGrade;
    use crate::domain::default_domain;
    use crate::domain::producer::{build_pow_commitment, PowBlockContent, PowChainSpec};
    use crate::domain::types::{DomainStatus, HubEcho, PoWDomainParameters};
    use crate::domain::VerifiedDomainCommitment;

    const DEV: u64 = 45_262;
    /// A genesis-seeded id: the launch genesis puts its work echo domain at 1.
    const DOMAIN: u32 = 1;

    fn echo() -> HubEcho {
        HubEcho {
            hub_chain_id: DEV,
            checkpoint_height: 10,
            checkpoint_hash: [6; 32],
            certificate_digest: [7; 32],
            delivered_root: [0; 32],
        }
    }

    /// A hub state with a work domain and a recorded certificate at 10.
    fn hub() -> (AccountState, crate::domain::types::ConsensusDomain) {
        let mut state = AccountState::new();
        let mut domain = default_domain(
            DOMAIN,
            ConsensusKind::PoW,
            DEV,
            crate::domain::POW_HEADER_CHAIN_ADAPTER,
            2,
        );
        domain.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 2 * (1u128 << 4),
            max_headers: 8,
        });
        state.settlement.domains.register(domain.clone()).unwrap();
        state
            .settlement
            .ldf
            .record_certificate(10, [7; 32])
            .unwrap();
        state.settlement.ldf.checkpoint_hashes.insert(10, [6; 32]);
        state.current_block_height = 12;
        (state, domain)
    }

    /// A work commitment whose target block echoes `echo`, with `blocks - 1`
    /// confirmations.
    fn mined(
        domain: &crate::domain::types::ConsensusDomain,
        echo: Option<HubEcho>,
        blocks: u8,
    ) -> VerifiedDomainCommitment {
        build_pow_commitment(&PowChainSpec {
            domain: domain.clone(),
            parent_hash: [1; 32],
            height: 1,
            difficulty_bits: 4,
            sequence: 1,
            producer: None,
            blocks: (0..blocks)
                .map(|i| PowBlockContent {
                    state_root: [i + 2; 32],
                    tx_root: [i + 2; 32],
                    event_root: [i + 2; 32],
                    timestamp_ms: 1_000 + u128::from(i),
                    hub_echo: if i == 0 { echo } else { None },
                    delivered: Vec::new(),
                })
                .collect(),
        })
        .unwrap()
    }

    /// A work commitment whose target block echoes `echo` and takes in
    /// `delivered`.
    fn mined_delivering(
        domain: &crate::domain::types::ConsensusDomain,
        echo: HubEcho,
        delivered: Vec<[u8; 32]>,
    ) -> Result<VerifiedDomainCommitment, String> {
        build_pow_commitment(&PowChainSpec {
            domain: domain.clone(),
            parent_hash: [1; 32],
            height: 1,
            difficulty_bits: 4,
            sequence: 1,
            producer: None,
            blocks: (0..7u8)
                .map(|i| PowBlockContent {
                    state_root: [i + 2; 32],
                    tx_root: [i + 2; 32],
                    event_root: [i + 2; 32],
                    timestamp_ms: 1_000 + u128::from(i),
                    hub_echo: (i == 0).then_some(echo),
                    delivered: if i == 0 {
                        delivered.clone()
                    } else {
                        Vec::new()
                    },
                })
                .collect(),
        })
    }

    #[test]
    fn the_delivery_list_is_bound_by_the_echo_the_header_commits() {
        use crate::settlement::delivery::{check_delivery_binding, delivered_root, DeliveryError};
        let (mut state, domain) = hub();
        state.settlement.delivery.enqueue(DOMAIN, [5; 32], 1, 9_000);
        let list = vec![[5u8; 32]];
        let mut bound = echo();
        bound.delivered_root = delivered_root(&list);
        let built = mined_delivering(&domain, bound, list.clone()).unwrap();
        assert_eq!(built.commitment.delivered, list);
        assert_eq!(
            check_delivery_binding(&state, &built.commitment, &built.proof),
            Ok(())
        );
        // A carrier that swaps the list is refused.
        let mut swapped = built.clone();
        swapped.commitment.delivered = vec![[6; 32]];
        assert_eq!(
            check_delivery_binding(&state, &swapped.commitment, &swapped.proof),
            Err(DeliveryError::Unbound(DOMAIN))
        );
        // A carrier that keeps the echo but drops the list is refused too.
        let mut stripped = built.clone();
        stripped.commitment.delivered.clear();
        assert_eq!(
            check_delivery_binding(&state, &stripped.commitment, &stripped.proof),
            Err(DeliveryError::Unbound(DOMAIN))
        );
        // A list without the opening that proves the header is refused.
        let mut unopened = built;
        unopened.commitment.echo_opening = None;
        assert_eq!(
            check_delivery_binding(&state, &unopened.commitment, &unopened.proof),
            Err(DeliveryError::Unbound(DOMAIN))
        );
        // The producer refuses a list its echo does not commit.
        assert!(mined_delivering(&domain, echo(), list).is_err());
    }

    /// Two blocks of one height both take the same hub messages in. The first
    /// takes them off the queue, and the second is no less a contradiction
    /// for naming messages the hub no longer holds for the domain.
    #[test]
    fn a_rival_that_takes_in_the_same_messages_freezes_the_domain() {
        use crate::domain::types::DomainStatus;
        use crate::settlement::delivery::delivered_root;
        use crate::settlement::domains::{
            execute_settlement_tx, SettlementTx, SettlementTxContext,
        };
        let (mut state, _) = hub();
        let row = state.settlement.domains.get_mut(DOMAIN).unwrap();
        row.bridge_enabled = true;
        let domain = row.clone();
        for id in [[5; 32], [6; 32]] {
            state.settlement.delivery.enqueue(DOMAIN, id, 1, 9_000);
        }
        let ctx = SettlementTxContext {
            sender: crate::core::address::Address::from([0xCB; 32]),
            chain_id: DEV,
            fee: 0,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        };
        let block = |list: Vec<[u8; 32]>| {
            let mut bound = echo();
            bound.delivered_root = delivered_root(&list);
            let built = mined_delivering(&domain, bound, list).unwrap();
            SettlementTx::SubmitCommitment(Box::new(built))
        };
        let (first, rival) = (block(vec![[5; 32], [6; 32]]), block(vec![[6; 32], [5; 32]]));
        execute_settlement_tx(&mut state, &ctx, &first).unwrap();
        assert!(state.settlement.delivery.is_empty());
        // The same block again changes nothing.
        execute_settlement_tx(&mut state, &ctx, &first).unwrap();
        let status = |state: &AccountState| state.settlement.domains.get(DOMAIN).unwrap().status;
        assert_eq!(status(&state), DomainStatus::Active);
        execute_settlement_tx(&mut state, &ctx, &rival).unwrap();
        assert_eq!(status(&state), DomainStatus::Frozen);
    }

    #[test]
    fn a_deep_work_echo_is_recorded_and_raises_the_grade() {
        let (mut state, domain) = hub();
        let built = mined(&domain, Some(echo()), 7);
        assert_eq!(built.commitment.hub_echo, Some(echo()));
        let outcome = record_commitment_echo(&mut state, DEV, &built.commitment, &built.proof);
        assert!(matches!(outcome, EchoOutcome::Recorded(_)), "{outcome:?}");
        let record = state.settlement.co_finality(10).unwrap();
        assert_eq!(record.grade, FinalityGrade::DualFamily);
        assert_eq!(record.legs[1].family, FinalityFamily::Work);
        assert_ne!(
            state.settlement.ldf.echo_root(),
            crate::consensus::ldf::LdfState::default().echo_root()
        );
    }

    #[test]
    fn a_domain_registered_in_a_block_cannot_buy_the_grade_with_its_echo() {
        // The same deep work echo, once from the genesis-seeded domain and
        // once from an otherwise identical domain at an id any account can
        // register in a block.
        let (mut state, domain) = hub();
        let mut bought = domain.clone();
        bought.id = 9;
        state.settlement.domains.register(bought.clone()).unwrap();
        let built = mined(&bought, Some(echo()), 7);
        let outcome = record_commitment_echo(&mut state, DEV, &built.commitment, &built.proof);
        assert!(
            matches!(&outcome, EchoOutcome::NotCounted(why) if why.contains("genesis")),
            "{outcome:?}"
        );
        assert!(state.settlement.co_finality(10).is_none_or(|record| {
            record.grade != FinalityGrade::DualFamily && record.grade != FinalityGrade::Triple
        }));
        assert_eq!(
            state.settlement.ldf.echo_root(),
            crate::consensus::ldf::LdfState::default().echo_root()
        );
        // The genesis-seeded domain's echo still counts.
        let seeded = mined(&domain, Some(echo()), 7);
        let outcome = record_commitment_echo(&mut state, DEV, &seeded.commitment, &seeded.proof);
        assert!(matches!(outcome, EchoOutcome::Recorded(_)), "{outcome:?}");
        assert_eq!(
            state.settlement.co_finality(10).unwrap().grade,
            FinalityGrade::DualFamily
        );
    }

    #[test]
    fn the_echo_domains_are_the_ids_only_genesis_seeds() {
        for id in 1..=7 {
            assert!(is_genesis_echo_domain(id), "{id}");
        }
        for id in [0, 8, 9, 4_096, u32::MAX] {
            assert!(!is_genesis_echo_domain(id), "{id}");
        }
        // Every launch echo domain of the shipped topology is one of them.
        for domain in crate::chain::genesis::BootstrapDomainConfig::mainnet_defaults() {
            assert!(is_genesis_echo_domain(domain.id), "{}", domain.id);
        }
    }

    #[test]
    fn a_shallow_work_echo_or_one_that_does_not_open_is_not_counted() {
        let (mut state, domain) = hub();
        let shallow = mined(&domain, Some(echo()), 3);
        assert!(matches!(
            record_commitment_echo(&mut state, DEV, &shallow.commitment, &shallow.proof),
            EchoOutcome::NotCounted(_)
        ));
        // The echo field swapped after mining: the header no longer opens it.
        let mut swapped = mined(&domain, Some(echo()), 7);
        let mut other = echo();
        other.checkpoint_height = 5;
        swapped.commitment.hub_echo = Some(other);
        assert!(matches!(
            record_commitment_echo(&mut state, DEV, &swapped.commitment, &swapped.proof),
            EchoOutcome::NotCounted(_)
        ));
        // An echo of another hub chain.
        let mut foreign = echo();
        foreign.hub_chain_id = 1;
        let built = mined(&domain, Some(foreign), 7);
        assert!(matches!(
            record_commitment_echo(&mut state, DEV, &built.commitment, &built.proof),
            EchoOutcome::NotCounted(_)
        ));
        assert!(state.settlement.ldf.echoes.is_empty());
        let plain = mined(&domain, None, 7);
        assert_eq!(
            record_commitment_echo(&mut state, DEV, &plain.commitment, &plain.proof),
            EchoOutcome::NoEcho
        );
    }

    #[test]
    fn a_contradicting_echo_freezes_the_domain_and_drops_its_echoes() {
        let (mut state, domain) = hub();
        let good = mined(&domain, Some(echo()), 7);
        assert!(matches!(
            record_commitment_echo(&mut state, DEV, &good.commitment, &good.proof),
            EchoOutcome::Recorded(_)
        ));
        let mut wrong = echo();
        wrong.certificate_digest = [9; 32];
        let bad = mined(&domain, Some(wrong), 7);
        assert_eq!(
            record_commitment_echo(&mut state, DEV, &bad.commitment, &bad.proof),
            EchoOutcome::Frozen
        );
        assert_eq!(
            state.settlement.domains.get(DOMAIN).unwrap().status,
            DomainStatus::Frozen
        );
        assert!(state.settlement.ldf.echoes.is_empty());
        assert_eq!(
            state.settlement.co_finality(10).unwrap().grade,
            FinalityGrade::Dual
        );
    }

    /// The work echo domain of a testnet carries no value and its floor is one
    /// anybody meets in seconds, so a mined block that lies about a
    /// certificate must not be a way to switch the domain off.
    #[test]
    fn a_mined_lie_about_a_certificate_does_not_switch_a_valueless_work_domain_off() {
        let (mut state, mut domain) = hub();
        domain.bridge_enabled = false;
        state
            .settlement
            .domains
            .get_mut(DOMAIN)
            .expect("the hub registers it")
            .bridge_enabled = false;
        let good = mined(&domain, Some(echo()), 7);
        assert!(matches!(
            record_commitment_echo(&mut state, DEV, &good.commitment, &good.proof),
            EchoOutcome::Recorded(_)
        ));
        let grade = state.settlement.co_finality(10).unwrap().grade;
        let mut wrong = echo();
        wrong.certificate_digest = [9; 32];
        let bad = mined(&domain, Some(wrong), 7);
        assert!(matches!(
            record_commitment_echo(&mut state, DEV, &bad.commitment, &bad.proof),
            EchoOutcome::NotCounted(_)
        ));
        assert_eq!(
            state.settlement.domains.get(DOMAIN).unwrap().status,
            DomainStatus::Active
        );
        assert_eq!(
            state.settlement.co_finality(10).unwrap().grade,
            grade,
            "the lie neither counts nor drops the honest echo"
        );
    }

    /// A deep work commitment whose target block has `state_root` and
    /// `tx_root` and carries no echo in its header.
    fn mined_with_roots(
        domain: &crate::domain::types::ConsensusDomain,
        state_root: [u8; 32],
        tx_root: [u8; 32],
    ) -> VerifiedDomainCommitment {
        build_pow_commitment(&PowChainSpec {
            domain: domain.clone(),
            parent_hash: [1; 32],
            height: 1,
            difficulty_bits: 4,
            sequence: 1,
            producer: None,
            blocks: (0..7u8)
                .map(|i| PowBlockContent {
                    state_root: if i == 0 { state_root } else { [i + 2; 32] },
                    tx_root: if i == 0 { tx_root } else { [i + 2; 32] },
                    event_root: [i + 2; 32],
                    timestamp_ms: 1_000 + u128::from(i),
                    hub_echo: None,
                    delivered: Vec::new(),
                })
                .collect(),
        })
        .unwrap()
    }

    fn trimmed(bytes: &[u8]) -> Vec<u8> {
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        bytes[first..].to_vec()
    }

    fn mpt_leaf(key: &[u8; 32], value: Vec<u8>) -> Vec<u8> {
        use crate::cross_domain::evm::{mpt, rlp};
        let path = mpt::hp_encode(&mpt::to_nibbles(key), true);
        rlp::encode(&rlp::Item::List(vec![
            rlp::Item::String(path),
            rlp::Item::String(value),
        ]))
    }

    /// An echo contract holding `digest` at `echoes[height]`: the opening and
    /// the state root it opens against.
    fn evm_fixture(height: u64, digest: [u8; 32]) -> (EchoOpening, [u8; 32]) {
        use crate::cross_domain::evm::{mpt, rlp};
        let contract = [0x42u8; 20];
        let slot_key = mpt::keccak256(&evm_echo_slot(height));
        let storage = mpt_leaf(&slot_key, rlp::encode(&rlp::Item::String(trimmed(&digest))));
        let storage_root = mpt::keccak256(&storage);
        let account_value = rlp::encode(&rlp::Item::List(vec![
            rlp::Item::String(vec![1]),
            rlp::Item::String(Vec::new()),
            rlp::Item::String(storage_root.to_vec()),
            rlp::Item::String(mpt::keccak256(b"echo contract").to_vec()),
        ]));
        let account = mpt_leaf(&mpt::keccak256(&contract), account_value);
        let state_root = mpt::keccak256(&account);
        (
            EchoOpening::EvmStorage {
                contract,
                account_proof: vec![account],
                storage_proof: vec![storage],
            },
            state_root,
        )
    }

    /// A transaction at index 1 with an echo output for `digest`: the opening
    /// and the transaction root it opens against.
    fn bitcoin_fixture(digest: [u8; 32]) -> (EchoOpening, [u8; 32]) {
        use crate::cross_domain::external::sha256d;
        let mut tx = vec![2, 0, 0, 0, 1];
        tx.extend_from_slice(&[0x11; 36]);
        tx.push(0);
        tx.extend_from_slice(&[0xff; 4]);
        tx.push(1);
        tx.extend_from_slice(&[0; 8]);
        tx.push(42);
        tx.extend_from_slice(&[0x6a, 40]);
        tx.extend_from_slice(BITCOIN_ECHO_TAG);
        tx.extend_from_slice(&digest);
        tx.extend_from_slice(&[0; 4]);
        let sibling = [0x33u8; 32];
        let txid = sha256d(&tx);
        let root = sha256d(&[sibling.as_slice(), txid.as_slice()].concat());
        (
            EchoOpening::BitcoinOutput {
                stripped_tx: tx,
                tx_index: 1,
                branch: vec![sibling],
            },
            root,
        )
    }

    /// A Cosmos module key holding `digest` for `height`: the opening and the
    /// state root it opens against.
    fn ics23_fixture(height: u64, digest: [u8; 32]) -> (EchoOpening, [u8; 32]) {
        use crate::execution::coordinator::migration::non_evm::{
            compute_ics23_leaf_hash, Ics23ExistenceProof, Ics23InnerOp,
        };
        use sha2::{Digest, Sha256};
        let key = ics23_echo_key(height);
        let leaf = compute_ics23_leaf_hash(&[0], &key, &digest);
        let sibling = [0x55u8; 32];
        let root: [u8; 32] = Sha256::digest([&[1u8][..], &leaf, &sibling].concat()).into();
        (
            EchoOpening::Ics23(Ics23ExistenceProof {
                key,
                value: digest.to_vec(),
                leaf_prefix: vec![0],
                path: vec![Ics23InnerOp {
                    prefix: vec![1],
                    suffix: sibling.to_vec(),
                }],
            }),
            root,
        )
    }

    /// The three external openings of `echo`, each in a commitment of the
    /// work domain whose roots it opens against.
    fn external_echoes(
        domain: &crate::domain::types::ConsensusDomain,
        echo: HubEcho,
    ) -> Vec<VerifiedDomainCommitment> {
        let digest = echo.digest();
        let height = echo.checkpoint_height;
        let (evm, evm_root) = evm_fixture(height, digest);
        let (btc, btc_root) = bitcoin_fixture(digest);
        let (cosmos, cosmos_root) = ics23_fixture(height, digest);
        [
            (evm, evm_root, [0x20; 32]),
            (btc, [0x21; 32], btc_root),
            (cosmos, cosmos_root, [0x22; 32]),
        ]
        .into_iter()
        .map(|(opening, state_root, tx_root)| {
            let mut built = mined_with_roots(domain, state_root, tx_root);
            built.commitment.hub_echo = Some(echo);
            built.commitment.echo_opening = Some(opening);
            built
        })
        .collect()
    }

    #[test]
    fn an_external_echo_opens_from_an_evm_slot_a_bitcoin_output_or_a_cosmos_key() {
        let (state, domain) = hub();
        for built in external_echoes(&domain, echo()) {
            let mut state = state.clone();
            let outcome = record_commitment_echo(&mut state, DEV, &built.commitment, &built.proof);
            assert!(matches!(outcome, EchoOutcome::Recorded(_)), "{outcome:?}");
            assert_eq!(
                state.settlement.co_finality(10).unwrap().grade,
                FinalityGrade::DualFamily
            );
        }
    }

    #[test]
    fn an_external_echo_of_another_certificate_is_not_counted_and_freezes_nothing() {
        let (state, domain) = hub();
        let mut wrong = echo();
        wrong.certificate_digest = [9; 32];
        for built in external_echoes(&domain, wrong) {
            let mut state = state.clone();
            assert!(matches!(
                record_commitment_echo(&mut state, DEV, &built.commitment, &built.proof),
                EchoOutcome::NotCounted(_)
            ));
            assert_eq!(
                state.settlement.domains.get(DOMAIN).unwrap().status,
                DomainStatus::Active
            );
            assert!(state.settlement.ldf.echoes.is_empty());
        }
    }

    #[test]
    fn an_external_opening_that_does_not_descend_from_an_attested_root_is_not_counted() {
        let (state, domain) = hub();
        for mut built in external_echoes(&domain, echo()) {
            // Another checkpoint's echo: the opening reads nothing or another digest.
            let mut later = echo();
            later.checkpoint_height = 20;
            let mut moved = built.clone();
            moved.commitment.hub_echo = Some(later);
            let mut s = state.clone();
            assert!(matches!(
                record_commitment_echo(&mut s, DEV, &moved.commitment, &moved.proof),
                EchoOutcome::NotCounted(_)
            ));
            // Roots that are not the ones the opening descends from.
            built.commitment.state_root = [0x77; 32];
            built.commitment.tx_root = [0x78; 32];
            let mut s = state.clone();
            assert!(matches!(
                record_commitment_echo(&mut s, DEV, &built.commitment, &built.proof),
                EchoOutcome::NotCounted(_)
            ));
            assert!(s.settlement.ldf.echoes.is_empty());
        }
        // A Bitcoin header binds no state root: an EVM opening is refused.
        let built = external_echoes(&domain, echo()).remove(0);
        let mut bitcoin = domain;
        bitcoin.finality_adapter = crate::domain::types::BITCOIN_SPV_ADAPTER.to_string();
        let attests = CommitmentAttestation::for_domain(&bitcoin);
        let opening = built.commitment.echo_opening.as_ref().unwrap();
        assert!(open_echo(opening, &bitcoin, &built.commitment, 10, &attests).is_err());
    }

    /// Anyone may write some key of a Cosmos chain. A key that ends with the
    /// length and the name of the echo key is still another key.
    #[test]
    fn a_key_that_ends_with_the_echo_key_is_not_the_echo() {
        use crate::execution::coordinator::migration::non_evm::{
            compute_ics23_leaf_hash, verify_ics23_existence, Ics23ExistenceProof,
        };
        let (version, digest) = ([0x00u8, 0x02, 0xf4, 0x03], [0x66u8; 32]);
        let echo_key = ics23_echo_key(10);
        let mut written = b"\x03someones-contract:".to_vec();
        written.push(u8::try_from(echo_key.len()).unwrap());
        written.extend_from_slice(&echo_key);
        // The whole tree is the one leaf its writer made.
        let root = compute_ics23_leaf_hash(&version, &written, &digest);
        let honest = Ics23ExistenceProof {
            key: written.clone(),
            value: digest.to_vec(),
            leaf_prefix: version.to_vec(),
            path: Vec::new(),
        };
        assert_eq!(verify_ics23_existence(&honest, &root).unwrap(), 1);

        let front = written.len() - echo_key.len() - 1;
        let mut hidden = version.to_vec();
        hidden.push(u8::try_from(written.len()).unwrap());
        hidden.extend_from_slice(&written[..front]);
        let forged = Ics23ExistenceProof {
            key: echo_key,
            leaf_prefix: hidden,
            ..honest
        };
        // The very bytes of the honest leaf, cut at another place.
        assert_eq!(
            compute_ics23_leaf_hash(&forged.leaf_prefix, &forged.key, &forged.value),
            root
        );
        assert!(verify_ics23_existence(&forged, &root).is_err());

        let (_, domain) = hub();
        let mut commitment = external_echoes(&domain, echo()).remove(2).commitment;
        commitment.state_root = root;
        let attests = CommitmentAttestation {
            state_root: true,
            ..CommitmentAttestation::for_domain(&domain)
        };
        assert!(open_echo(
            &EchoOpening::Ics23(forged),
            &domain,
            &commitment,
            10,
            &attests
        )
        .is_err());
    }

    #[test]
    fn only_op_return_pushes_are_read_from_a_stripped_transaction() {
        let (opening, _) = bitcoin_fixture([4; 32]);
        let EchoOpening::BitcoinOutput { stripped_tx, .. } = opening else {
            unreachable!()
        };
        let data = op_return_data(&stripped_tx).unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(bitcoin_echo_digest(data[0]), Some([4; 32]));
        let mut trailing = stripped_tx.clone();
        trailing.push(0);
        assert!(op_return_data(&trailing).is_err());
        assert!(op_return_data(&stripped_tx[..stripped_tx.len() - 1]).is_err());
        let mut no_inputs = stripped_tx;
        no_inputs[4] = 0;
        assert!(op_return_data(&no_inputs).is_err());
    }
}
