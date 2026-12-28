//! Echo attestations: another domain's own finality over an LDF checkpoint.
//!
//! An echo raises the [`crate::consensus::universal_finality::FinalityGrade`]
//! of a final checkpoint; it never makes a checkpoint final and never lowers
//! one. When an echo domain stops, only the grade falls (finality goes on).
//!
//! Eligibility of an echo domain:
//!
//! 1. its family is derived from its consensus kind
//!    ([`FinalityFamily::derive`]);
//! 2. a `Work` family echo counts only after
//!    [`super::params::LdfParams::work_echo_min_conf`] confirmations; its
//!    reversibility class stays visible in the `CoFinality` record;
//! 3. a domain that shares the hub's own engine (the in-tree `PoS` domain) is
//!    not an echo domain;
//! 4. a domain whose signer set intersects lane A, lane B or an already
//!    counted domain of **any** family above
//!    [`super::params::LdfParams::overlap_cap_bps`] is not counted
//!    separately: signer sets that intersect are one independence group,
//!    whatever families their consensus kinds derive to, and one group is
//!    one confirmation;
//! 5. an echo older than [`super::params::LdfParams::echo_stale_checkpoints`]
//!    checkpoints is stale;
//! 6. a stake-quorum or authority domain whose signer set cannot be derived
//!    (no signer, or no weight) has no group of its own: it falls into the
//!    local lanes' group and adds nothing, so it is not counted;
//! 7. only a domain the hub's genesis seeded echoes
//!    ([`crate::settlement::hub_echo::is_genesis_echo_domain`]): a domain any
//!    account registers in a block chooses its own signers or difficulty, so
//!    its echo would buy a grade rather than earn it.
//!
//! The echo window's root is the header's `echo_root`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::lanes::intersection_bps;
use super::params::LdfParams;
use crate::consensus::universal_finality::{FinalityFamily, FinalityGuarantee};
use crate::core::hash::hash_fields_bytes;

/// An echo domain as the hub sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoDomain {
    /// The domain id.
    pub domain_id: u32,
    /// Its derived family.
    pub family: FinalityFamily,
    /// Its finality adapter, such as `bft-quorum-commit`.
    pub adapter: String,
    /// Its signer set and weights (empty for a work domain).
    #[serde(with = "crate::core::map_keys")]
    pub signers: BTreeMap<[u8; 32], u128>,
    /// Whether it runs the hub's own consensus engine.
    pub shares_hub_engine: bool,
}

/// One echo attestation: what the hub records when a domain's commitment
/// carries a valid echo of an LDF-final checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoAttestation {
    /// The LDF checkpoint height echoed.
    pub checkpoint: u64,
    /// The echoed checkpoint block hash.
    pub checkpoint_hash: [u8; 32],
    /// The digest of that checkpoint's LDF certificate.
    pub certificate_digest: [u8; 32],
    /// The echoing domain.
    pub domain_id: u32,
    /// The echoing domain's derived family.
    pub family: FinalityFamily,
    /// The domain height whose finality carries the echo.
    pub domain_height: u64,
    /// The digest of the domain commitment that carried the echo.
    pub commitment_digest: [u8; 32],
    /// The digest of the domain's finality proof for that height.
    pub domain_finality_digest: [u8; 32],
    /// Confirmations on the domain (work family).
    pub confirmations: u64,
    /// The echo leg's own guarantee, kept apart from the LDF leg.
    pub guarantee: FinalityGuarantee,
}

impl EchoAttestation {
    /// The digest the echo window commits.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        // Bincode cannot fail on these derived types (no custom serializer, no
        // unsized sequence); the fallbacks only keep a panic off this path.
        let guarantee =
            bincode::serialize(&self.guarantee).unwrap_or_else(|_| b"budlum/guarantee".to_vec());
        let family = bincode::serialize(&self.family).unwrap_or_default();
        hash_fields_bytes(&[
            b"BDLM_ECHO_ATTEST_V2",
            &self.checkpoint.to_le_bytes(),
            &self.checkpoint_hash,
            &self.certificate_digest,
            &self.domain_id.to_le_bytes(),
            &family,
            &self.domain_height.to_le_bytes(),
            &self.commitment_digest,
            &self.domain_finality_digest,
            &self.confirmations.to_le_bytes(),
            &guarantee,
        ])
    }
}

/// This type is exposed for the tests in `src/tests/ldf_scenarios.rs`.
///
/// Why an echo is not counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoRefusal {
    /// The attestation names another domain.
    DomainMismatch,
    /// The domain runs the hub's own engine.
    SharesHubEngine,
    /// A work echo below the confirmation depth.
    NotDeepEnough { have: u64, need: u64 },
    /// The echo is older than the stale bound.
    Stale { checkpoint: u64, current: u64 },
    /// The certificate digest is not the one recorded for the checkpoint.
    CertificateMismatch,
    /// The domain's signers overlap another set above the cap.
    Overlap { bps: u16, cap: u16 },
    /// A signed family whose signer set could not be derived: its
    /// independence from the lanes cannot be shown, so it counts as their
    /// group and adds nothing.
    NoSignerSet,
}

/// The sets an echo domain must stay apart from.
#[derive(Debug, Clone, Copy)]
pub struct EchoContext<'a> {
    /// Lane A weights.
    pub lane_a: &'a BTreeMap<[u8; 32], u128>,
    /// Lane B weights.
    pub lane_b: &'a BTreeMap<[u8; 32], u128>,
    /// Echo domains of every family already counted for the checkpoint.
    pub counted: &'a [&'a EchoDomain],
    /// The current checkpoint height.
    pub current_checkpoint: u64,
    /// The certificate digest recorded for the echoed checkpoint.
    pub recorded_certificate: Option<[u8; 32]>,
    /// The parameters.
    pub params: &'a LdfParams,
}

/// Check whether `att` from `domain` counts.
///
/// # Errors
///
/// [`EchoRefusal`] naming the first rule it breaks.
pub fn check_echo(
    att: &EchoAttestation,
    domain: &EchoDomain,
    ctx: &EchoContext<'_>,
) -> Result<(), EchoRefusal> {
    if att.domain_id != domain.domain_id {
        return Err(EchoRefusal::DomainMismatch);
    }
    if domain.shares_hub_engine {
        return Err(EchoRefusal::SharesHubEngine);
    }
    if domain.family == FinalityFamily::Work && att.confirmations < ctx.params.work_echo_min_conf {
        return Err(EchoRefusal::NotDeepEnough {
            have: att.confirmations,
            need: ctx.params.work_echo_min_conf,
        });
    }
    let stale_after = ctx
        .params
        .echo_stale_checkpoints
        .saturating_mul(ctx.params.checkpoint_blocks);
    if ctx.current_checkpoint.saturating_sub(att.checkpoint) > stale_after {
        return Err(EchoRefusal::Stale {
            checkpoint: att.checkpoint,
            current: ctx.current_checkpoint,
        });
    }
    if ctx.recorded_certificate != Some(att.certificate_digest) {
        return Err(EchoRefusal::CertificateMismatch);
    }
    let signed = matches!(
        domain.family,
        FinalityFamily::StakeQuorum | FinalityFamily::Authority
    );
    if signed && domain.signers.values().all(|weight| *weight == 0) {
        return Err(EchoRefusal::NoSignerSet);
    }
    let cap = ctx.params.overlap_cap_bps;
    let mut others: Vec<&BTreeMap<[u8; 32], u128>> = vec![ctx.lane_a, ctx.lane_b];
    others.extend(
        ctx.counted
            .iter()
            .filter(|d| d.domain_id != domain.domain_id)
            .map(|d| &d.signers),
    );
    for other in others {
        let bps = intersection_bps(&domain.signers, other);
        if bps > cap {
            return Err(EchoRefusal::Overlap { bps, cap });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(id: u32, family: FinalityFamily, signers: &[(u8, u128)]) -> EchoDomain {
        EchoDomain {
            domain_id: id,
            family,
            adapter: "bft-quorum-commit".into(),
            signers: signers.iter().map(|(i, w)| ([*i; 32], *w)).collect(),
            shares_hub_engine: false,
        }
    }

    fn att(id: u32, checkpoint: u64, confirmations: u64) -> EchoAttestation {
        EchoAttestation {
            checkpoint,
            checkpoint_hash: [6; 32],
            certificate_digest: [7; 32],
            domain_id: id,
            family: FinalityFamily::StakeQuorum,
            domain_height: 100,
            commitment_digest: [5; 32],
            domain_finality_digest: [8; 32],
            confirmations,
            guarantee: FinalityGuarantee::settlement_hub(),
        }
    }

    #[test]
    fn echo_rules_hold() {
        let p = LdfParams::testnet();
        let lane_a: BTreeMap<[u8; 32], u128> = [([1; 32], 10)].into_iter().collect();
        let lane_b: BTreeMap<[u8; 32], u128> = [([2; 32], 10)].into_iter().collect();
        let ctx = EchoContext {
            lane_a: &lane_a,
            lane_b: &lane_b,
            counted: &[],
            current_checkpoint: 100,
            recorded_certificate: Some([7; 32]),
            params: &p,
        };
        let bft = domain(3, FinalityFamily::StakeQuorum, &[(10, 5), (11, 5)]);
        check_echo(&att(3, 100, 0), &bft, &ctx).unwrap();

        let mut pos = bft.clone();
        pos.shares_hub_engine = true;
        assert_eq!(
            check_echo(&att(3, 100, 0), &pos, &ctx),
            Err(EchoRefusal::SharesHubEngine)
        );

        let pow = domain(1, FinalityFamily::Work, &[]);
        assert!(matches!(
            check_echo(&att(1, 100, 2), &pow, &ctx),
            Err(EchoRefusal::NotDeepEnough { .. })
        ));
        check_echo(&att(1, 100, 6), &pow, &ctx).unwrap();

        assert!(matches!(
            check_echo(&att(3, 50, 0), &bft, &ctx),
            Err(EchoRefusal::Stale { .. })
        ));

        let overlapping = domain(5, FinalityFamily::StakeQuorum, &[(1, 10)]);
        assert!(matches!(
            check_echo(&att(5, 100, 0), &overlapping, &ctx),
            Err(EchoRefusal::Overlap { .. })
        ));

        let twin = domain(6, FinalityFamily::StakeQuorum, &[(10, 5), (12, 5)]);
        let counted = [&bft];
        let ctx2 = EchoContext {
            counted: &counted,
            ..ctx
        };
        assert!(matches!(
            check_echo(&att(6, 100, 0), &twin, &ctx2),
            Err(EchoRefusal::Overlap { bps: 5_000, .. })
        ));

        let mut wrong = att(3, 100, 0);
        wrong.certificate_digest = [0; 32];
        assert_eq!(
            check_echo(&wrong, &bft, &ctx),
            Err(EchoRefusal::CertificateMismatch)
        );
        assert_ne!(att(3, 100, 0).digest(), att(3, 100, 1).digest());
    }

    #[test]
    fn echoes_that_share_signers_are_one_group_across_families() {
        let p = LdfParams::testnet();
        let lane_a: BTreeMap<[u8; 32], u128> = [([1; 32], 10)].into_iter().collect();
        let lane_b: BTreeMap<[u8; 32], u128> = [([2; 32], 10)].into_iter().collect();
        let stake = domain(3, FinalityFamily::StakeQuorum, &[(10, 5), (11, 5)]);
        let counted = [&stake];
        let ctx = EchoContext {
            lane_a: &lane_a,
            lane_b: &lane_b,
            counted: &counted,
            current_checkpoint: 100,
            recorded_certificate: Some([7; 32]),
            params: &p,
        };
        // The same signers under an authority kind are not a second
        // confirmation: the family label does not make them independent.
        let mut authority_twin = domain(4, FinalityFamily::Authority, &[(10, 1), (11, 1)]);
        let mut twin_att = att(4, 100, 0);
        twin_att.family = FinalityFamily::Authority;
        assert!(matches!(
            check_echo(&twin_att, &authority_twin, &ctx),
            Err(EchoRefusal::Overlap { bps: 10_000, .. })
        ));
        // Disjoint signers of another family still count.
        authority_twin.signers = [([20; 32], 1), ([21; 32], 1)].into_iter().collect();
        check_echo(&twin_att, &authority_twin, &ctx).unwrap();
        // A signed family with no derivable signer set adds nothing.
        authority_twin.signers.clear();
        assert_eq!(
            check_echo(&twin_att, &authority_twin, &ctx),
            Err(EchoRefusal::NoSignerSet)
        );
        // A work echo carries no signer set and needs none.
        let work = domain(1, FinalityFamily::Work, &[]);
        check_echo(&att(1, 100, 6), &work, &ctx).unwrap();
    }
}
