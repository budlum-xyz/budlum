//! The hub side of an echo: a domain's own finality over an LDF checkpoint.
//!
//! An in-tree echo domain writes [`HubEcho`] into its next block after it
//! verified the checkpoint's LDF certificate itself. The block reaches the
//! hub as a [`DomainCommitment`] whose finality proof the hub already checks
//! with the domain's adapter. When that commitment advances the domain, the
//! hub opens the echo from the certified block hash
//! ([`crate::domain::types::EchoOpening`]), checks it against its own LDF
//! window and the eligibility rules ([`check_echo`]) and records an
//! [`EchoAttestation`]: the checkpoint's grade rises, its finality does not
//! change. An echo that names another certificate or another block for a
//! checkpoint the hub recorded is a contradiction: the domain is frozen and
//! all its echoes leave the window.

use std::collections::BTreeMap;

use crate::consensus::ldf::echo::{check_echo, EchoAttestation, EchoContext, EchoDomain};
use crate::consensus::ldf::params::LdfParams;
use crate::core::account::AccountState;
use crate::domain::finality_adapter::{hash_finality_proof, FinalityProof};
use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainCommitment};
use crate::settlement::domains::CommitmentAttestation;
use crate::settlement::universal_finality::{FinalityFamily, FinalityGuarantee};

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
        _ => 0,
    }
}

/// The echo domain record of `domain` as the eligibility rules read it. A
/// domain of the hub's own kind runs the hub's engine (the in-tree PoS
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
    if !CommitmentAttestation::for_proof(&domain, proof).hub_echo {
        return EchoOutcome::NotCounted("the domain's proof binds no hub echo".into());
    }
    if echo.hub_chain_id != chain_id {
        return EchoOutcome::NotCounted("the echo names another hub chain".into());
    }
    let opened = commitment.echo_opening.as_ref().and_then(|opening| {
        opening.open(
            &domain,
            commitment.domain_height,
            &commitment.domain_block_hash,
        )
    });
    if opened != Some(echo.digest()) {
        return EchoOutcome::NotCounted(
            "the echo does not open from the certified block hash".into(),
        );
    }
    let ldf = &state.settlement.ldf;
    let recorded = ldf.certificates.get(&echo.checkpoint_height).copied();
    if let Some(digest) = recorded {
        let hash = ldf.checkpoint_hashes.get(&echo.checkpoint_height);
        if digest != echo.certificate_digest || hash.is_some_and(|h| *h != echo.checkpoint_hash) {
            let reason = format!(
                "domain {} echoed checkpoint {} with another certificate or block than the hub recorded",
                domain.id, echo.checkpoint_height
            );
            let _ = crate::settlement::domains::freeze_domain(state, domain.id, reason);
            state.settlement.ldf.drop_domain_echoes(domain.id);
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
    let ctx = EchoContext {
        lane_a: &lane_a,
        lane_b: &lane_b,
        counted_same_family: &[],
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
        guarantee: FinalityGuarantee::for_proof(&domain, proof, chain_id_requires_pq(chain_id)),
    };
    if let Err(refusal) = check_echo(&att, &candidate, &ctx) {
        return EchoOutcome::NotCounted(format!("{refusal:?}"));
    }
    let digest = att.digest();
    state.settlement.ldf.record_echo_attestation(&att);
    EchoOutcome::Recorded(digest)
}

/// Whether the hub requires post-quantum quorum signatures (mainnet).
fn chain_id_requires_pq(chain_id: u64) -> bool {
    chain_id
        == crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value()
}

/// The domain-side rule (in-tree domains): a domain block that echoes a
/// checkpoint the hub has no certificate for, or names it with another
/// block or certificate, is invalid under the domain's own rules. The domain
/// node runs the hub's light client, here the hub state it validates
/// against. `delivered` is the list of hub messages the block takes in: the
/// echo commits its root. Returns the echo the block's digest opens to.
///
/// # Errors
///
/// The block's echo digest matches no recorded checkpoint of the hub's
/// window with that delivery list.
pub fn check_domain_block_echo(
    digest: &[u8; 32],
    hub: &AccountState,
    hub_chain_id: u64,
    delivered: &[crate::cross_domain::message::MessageId],
) -> Result<crate::domain::types::HubEcho, String> {
    let delivered_root = crate::settlement::delivery::delivered_root(delivered);
    let ldf = &hub.settlement.ldf;
    ldf.certificates
        .iter()
        .rev()
        .find_map(|(height, certificate)| {
            let hash = ldf.checkpoint_hashes.get(height)?;
            let echo = crate::domain::types::HubEcho {
                hub_chain_id,
                checkpoint_height: *height,
                checkpoint_hash: *hash,
                certificate_digest: *certificate,
                delivered_root,
            };
            (echo.digest() == *digest).then_some(echo)
        })
        .ok_or_else(|| {
            "the block echoes a hub checkpoint without a recorded LDF certificate".to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::plugin::default_domain;
    use crate::domain::producer::{build_pow_commitment, PowBlockContent, PowChainSpec};
    use crate::domain::types::{DomainStatus, HubEcho, PoWDomainParameters};
    use crate::domain::VerifiedDomainCommitment;
    use crate::settlement::universal_finality::FinalityGrade;

    const DEV: u64 = 45_262;
    const DOMAIN: u32 = 9;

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
        state.settlement.delivery.enqueue(DOMAIN, [5; 32], 1);
        let list = vec![[5u8; 32]];
        let mut bound = echo();
        bound.delivered_root = delivered_root(&list);
        let built = mined_delivering(&domain, bound, list.clone()).unwrap();
        assert_eq!(built.commitment.delivered, list);
        assert_eq!(
            check_delivery_binding(&state, &built.commitment, &built.proof),
            Ok(())
        );
        // The domain-side rule reconstructs the same echo from the list.
        assert_eq!(
            check_domain_block_echo(&bound.digest(), &state, DEV, &list),
            Ok(bound)
        );
        assert!(check_domain_block_echo(&bound.digest(), &state, DEV, &[]).is_err());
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

    #[test]
    fn a_deep_work_echo_is_recorded_and_raises_the_grade() {
        let (mut state, domain) = hub();
        let built = mined(&domain, Some(echo()), 7);
        assert_eq!(built.commitment.hub_echo, Some(echo()));
        let outcome = record_commitment_echo(&mut state, DEV, &built.commitment, &built.proof);
        assert!(matches!(outcome, EchoOutcome::Recorded(_)), "{outcome:?}");
        let record = state.settlement.ldf.co_finality(10).unwrap();
        assert_eq!(record.grade, FinalityGrade::DualFamily);
        assert_eq!(record.legs[1].family, FinalityFamily::Work);
        assert_ne!(
            state.settlement.ldf.echo_root(),
            crate::consensus::ldf::LdfState::default().echo_root()
        );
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
            state.settlement.ldf.co_finality(10).unwrap().grade,
            FinalityGrade::Dual
        );
    }

    #[test]
    fn a_domain_block_may_echo_only_a_recorded_checkpoint() {
        let (state, _) = hub();
        assert_eq!(
            check_domain_block_echo(&echo().digest(), &state, DEV, &[]),
            Ok(echo())
        );
        let mut unknown = echo();
        unknown.checkpoint_height = 15;
        assert!(check_domain_block_echo(&unknown.digest(), &state, DEV, &[]).is_err());
        assert!(check_domain_block_echo(&echo().digest(), &state, 1, &[]).is_err());
    }
}
