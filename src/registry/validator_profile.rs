//! Validator profiles for the operator market.
//!
//! A profile states facts the chain holds and nothing else: bonded stake and
//! how much of it is delegated, the commission and when it last changed, the
//! jail and slash record, the epochs in a row the liveness tracker counted as
//! missed and the suspension that follows from them, and the lane keys with
//! the slots they sign. There is no score, no ranking and no yield figure: a
//! delegator reads what happened, not a promise of what will.
//!
//! A work-lane member has a profile of its own: what its operator reads before
//! it hands the member's keys over.
//!
//! The declared region and hardware tier have no transaction door yet, so a
//! profile reports them as undeclared rather than inventing a value.

use crate::consensus::ldf::sig::LaneKey;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::registry::role::roles;
use std::collections::{BTreeMap, BTreeSet};

fn hex0x(address: &Address) -> String {
    format!("0x{}", address.to_hex())
}

/// A lane key as a profile names it: the slots its era covers and its digest.
fn lane_key(key: &LaneKey) -> serde_json::Value {
    serde_json::json!({
        "schemeId": key.scheme_id().0,
        "eraStart": key.era_start(),
        "eraEnd": key.era_end(),
        "digest": format!("0x{}", hex::encode(key.digest())),
    })
}

/// The work-lane profile of `address`: its bond, the eras of its keys, its
/// place on the committee and its HCLE head, or the exit it waits for. `None`
/// when the account never joined the work lane or has withdrawn its bond.
#[must_use]
pub fn work_member_profile(state: &AccountState, address: &Address) -> Option<serde_json::Value> {
    let lane = &state.settlement.work_lane;
    if let Some(exit) = lane.exits.get(&address.0) {
        return Some(serde_json::json!({
            "address": hex0x(address),
            "status": "exiting",
            "bond": u64::try_from(exit.bond).ok(),
            "releaseEpoch": exit.release_epoch,
            "key": lane_key(&exit.key),
        }));
    }
    let member = lane.members.get(&address.0)?;
    let next_eras: Vec<serde_json::Value> = lane
        .next_keys
        .get(&address.0)
        .into_iter()
        .flatten()
        .map(|era| {
            serde_json::json!({
                "key": lane_key(&era.key),
                "standby": era.standby.as_ref().map(lane_key),
            })
        })
        .collect();
    let next_hcle = lane.next_hcle.get(&address.0).map(|next| {
        serde_json::json!({
            "commitment": format!("0x{}", hex::encode(next.commitment)),
            "fromEpoch": next.from_epoch,
        })
    });
    Some(serde_json::json!({
        "address": hex0x(address),
        "status": "member",
        "bond": u64::try_from(member.bond).ok(),
        "joinedEpoch": member.joined_epoch,
        "onCommittee": state.settlement.ldf.committee.get(&address.0).is_some(),
        "key": lane_key(&member.key),
        "standby": member.standby.as_ref().map(lane_key),
        "nextEras": next_eras,
        "maxErasAhead": crate::consensus::ldf::lanes::MAX_WORK_ERAS_AHEAD,
        // Counted along the lane, two leaves a slot.
        "lastLeaf": member.last_leaf,
        "hcleCommitment": format!("0x{}", hex::encode(member.hcle_commitment)),
        "nextHcle": next_hcle,
    }))
}

/// The queues and the history a profile reads, by validator.
///
/// They are not kept by validator, so each is a scan. One scan gathers them for
/// every profile of an answer: a list that scanned them for each of its rows
/// cost the validators times the queue, on the task that applies blocks.
#[derive(Default)]
struct Gathered {
    pending_exit: BTreeMap<Address, u64>,
    slashes: BTreeMap<Address, Vec<serde_json::Value>>,
    own_exits: BTreeMap<Address, Vec<serde_json::Value>>,
}

impl Gathered {
    fn read(state: &AccountState, wanted: &BTreeSet<Address>) -> Self {
        let mut gathered = Self::default();
        for entry in state.registry.delegation_exits() {
            if wanted.contains(&entry.validator) {
                let total = gathered.pending_exit.entry(entry.validator).or_default();
                *total = total.saturating_add(entry.amount);
            }
        }
        for record in state.registry.slashing_history() {
            if wanted.contains(&record.report.offender) {
                let slashes = gathered.slashes.entry(record.report.offender).or_default();
                slashes.push(serde_json::json!({
                    "condition": format!("{:?}", record.report.condition()),
                    "penalty": record.penalty,
                    "remainingStake": record.remaining_stake,
                }));
            }
        }
        // The validator's own stake on its way out: still slashable, so it is
        // part of the record until each entry is released.
        for entry in &state.unbonding_queue {
            if wanted.contains(&entry.address) {
                let exits = gathered.own_exits.entry(entry.address).or_default();
                exits.push(serde_json::json!({
                    "amount": entry.amount,
                    "releaseEpoch": entry.release_epoch,
                }));
            }
        }
        gathered
    }
}

/// The profile of `address`, or `None` when it is not a validator.
#[must_use]
pub fn validator_profile(state: &AccountState, address: &Address) -> Option<serde_json::Value> {
    let mut gathered = Gathered::read(state, &BTreeSet::from([*address]));
    profile_of(state, address, &mut gathered)
}

fn profile_of(
    state: &AccountState,
    address: &Address,
    gathered: &mut Gathered,
) -> Option<serde_json::Value> {
    let validator = state.validators.get(address)?;
    let registry = &state.registry;
    let delegated = registry.delegated_stake(address);
    let delegators = registry.delegations_for(address).len();
    let pending_exit = gathered.pending_exit.remove(address).unwrap_or(0);
    // The live rate, read through the registry accessor: one place states
    // what a validator charges today, and the profile is the caller that
    // shows it to a delegator.
    let commission_ppm = registry.validator_commission_ppm(address);
    let commission = registry.validator_commission(address);
    let slashes = gathered.slashes.remove(address).unwrap_or_default();
    let own_exits = gathered.own_exits.remove(address).unwrap_or_default();
    let ldf = &state.settlement.ldf;
    let epoch = state.epoch_index;
    let hcle = validator.hcle.as_ref();
    Some(serde_json::json!({
        "address": hex0x(address),
        "stake": validator.stake,
        "selfStake": validator.stake.saturating_sub(delegated),
        "delegatedStake": delegated,
        "delegators": delegators,
        "pendingDelegationExit": pending_exit,
        "pendingSelfExit": own_exits,
        "commissionPpm": commission_ppm,
        "commissionLastChangeEpoch": commission.map(|c| c.last_change_epoch),
        // The first epoch the live rate prices, so a delegator can see a
        // change before it taxes their rewards.
        "commissionEffectiveEpoch": registry.validator_commission_effective_epoch(address),
        "active": validator.active,
        "eligible": validator.is_eligible(state.epoch_index),
        "registeredValidatorRole": registry.is_active(address, roles::VALIDATOR),
        "consensusKeysRegistered": !validator.bls_public_key.is_empty(),
        "jailed": validator.jailed,
        "jailUntilEpoch": validator.jail_until,
        "slashed": validator.slashed,
        "slashCount": slashes.len(),
        "slashes": slashes,
        // In a row; the suspension follows from them. It ends when the
        // validator asks for it (`bud validator resume`), one epoch later.
        "missedEpochs": state.liveness.missed_count(address),
        "suspended": state.liveness.is_suspended(address),
        "resumeEpoch": state.liveness.resume_epoch(address),
        "laneKey": LaneKey::from_bytes(&validator.lane_key).ok().as_ref().map(lane_key),
        "laneStandby": ldf.lane_a_standby.get(&address.0).map(lane_key),
        "nextLaneKey": ldf.lane_a_next.get(&address.0).map(lane_key),
        "nextLaneStandby": ldf.lane_a_next_standby.get(&address.0).map(lane_key),
        // Each block the validator leads opens one link of the chain in force.
        // The next chain counts from its own epoch.
        "hcle": hcle.and_then(|chains| chains.at_epoch(epoch)).map(|chain| serde_json::json!({
            "commitment": format!("0x{}", hex::encode(chain.commitment())),
            "linksLeft": chain.remaining(),
        })),
        "nextHcle": hcle.and_then(|chains| chains.waiting(epoch)).map(|(chain, from)| {
            serde_json::json!({
                "commitment": format!("0x{}", hex::encode(chain.commitment())),
                "linksLeft": chain.remaining(),
                "fromEpoch": from,
            })
        }),
        "lastProposedBlock": validator.last_proposed_block,
        "declaredRegion": serde_json::Value::Null,
        "declaredHardwareTier": serde_json::Value::Null,
    }))
}

/// The profiles of the first `take` validators, in address order.
#[must_use]
pub fn validator_profiles(state: &AccountState, take: usize) -> Vec<serde_json::Value> {
    let listed: BTreeSet<Address> = state.validators.keys().take(take).copied().collect();
    let mut gathered = Gathered::read(state, &listed);
    listed
        .iter()
        .filter_map(|address| profile_of(state, address, &mut gathered))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever delegates to a validator reads its slashes here, the ones for
    /// two sealed blocks included, and one fault stands there once.
    #[test]
    fn a_double_sign_stands_in_the_profile_once() {
        let validator = Address::from([0x63; 32]);
        let mut state = AccountState::new();
        state.add_validator(validator, 10_000);
        let header = |at: u128| {
            let mut block = crate::core::block::Block::new(7, "parent".into(), vec![]);
            block.producer = Some(validator);
            block.timestamp = at;
            block.hash = block.calculate_hash();
            crate::core::block::BlockHeader::from_block(&block)
        };
        let evidence =
            crate::consensus::pos::SlashingEvidence::new(header(1), header(2), vec![], vec![]);
        for _ in 0..2 {
            state.apply_slashing(std::slice::from_ref(&evidence), 500_000);
        }
        let profile = validator_profile(&state, &validator).unwrap();
        assert_eq!(profile["slashed"], true);
        assert_eq!(profile["slashCount"], 1);
        assert_eq!(
            profile["slashes"][0],
            serde_json::json!({
                "condition": "DoubleSign",
                "penalty": 5_000,
                "remainingStake": 5_000,
            })
        );
    }

    #[test]
    fn a_profile_states_bond_delegation_and_commission_facts() {
        let validator = Address::from([0x61; 32]);
        let delegator = Address::from([0x62; 32]);
        let mut state = AccountState::new();
        state.add_validator(validator, 10_000);
        // The rate is set before the delegation exists, because the registry
        // caps a first rate at `max_commission_change_ppm_per_epoch` once
        // stake is delegated (a validator holding delegators cannot jump from
        // 0 to a high rate in one epoch and take the jump out of their next
        // payout). The profile states the rate that is in force either way;
        // what is being pinned here is that it reports 5 %, not which epoch
        // the registry would have allowed it in.
        state.set_validator_commission(&validator, 50_000).unwrap();
        state.add_balance(&delegator, 500);
        state
            .delegate_to_validator(&delegator, &validator, 500)
            .unwrap();

        let profile = validator_profile(&state, &validator).unwrap();
        assert_eq!(profile["stake"], 10_500);
        assert_eq!(profile["selfStake"], 10_000);
        assert_eq!(profile["delegatedStake"], 500);
        assert_eq!(profile["delegators"], 1);
        assert_eq!(profile["commissionPpm"], 50_000);
        assert_eq!(profile["slashCount"], 0);
        assert_eq!(profile["pendingSelfExit"], serde_json::json!([]));
        state
            .unbonding_queue
            .push(crate::core::account::UnbondingEntry {
                address: validator,
                amount: 40,
                release_epoch: 9,
            });
        assert_eq!(
            validator_profile(&state, &validator).unwrap()["pendingSelfExit"],
            serde_json::json!([{ "amount": 40, "releaseEpoch": 9 }])
        );
        assert!(profile["laneKey"].is_null(), "no consensus keys yet");
        assert!(profile["declaredRegion"].is_null());
        assert!(profile.get("score").is_none() && profile.get("apy").is_none());

        assert!(validator_profile(&state, &delegator).is_none());
        assert_eq!(validator_profiles(&state, 10).len(), 1);
    }

    /// The list gathers the queues and the slashes once for all its rows; each
    /// row still has to be the profile its validator is asked for alone.
    #[test]
    fn a_listed_profile_is_the_profile_asked_for_alone() {
        let validators: Vec<Address> = (0..6u8).map(|n| Address::from([0x70 + n; 32])).collect();
        let delegator = Address::from([0x62; 32]);
        let mut state = AccountState::new();
        state.add_balance(&delegator, 10_000);
        for (n, validator) in (1u64..).zip(&validators) {
            state.add_validator(*validator, 10_000);
            state
                .delegate_to_validator(&delegator, validator, 100 * n)
                .unwrap();
            for part in 1..n {
                state
                    .registry
                    .begin_delegation_unbonding(delegator, *validator, 10 * part, 1)
                    .unwrap();
                state
                    .unbonding_queue
                    .push(crate::core::account::UnbondingEntry {
                        address: *validator,
                        amount: part,
                        release_epoch: 9 + part,
                    });
            }
            if n % 2 == 0 {
                let vote = |hash: u8| {
                    let mut block = crate::core::block::Block::new(7, "parent".into(), vec![]);
                    block.producer = Some(*validator);
                    block.timestamp = u128::from(hash);
                    block.hash = block.calculate_hash();
                    crate::core::block::BlockHeader::from_block(&block)
                };
                let evidence =
                    crate::consensus::pos::SlashingEvidence::new(vote(1), vote(2), vec![], vec![]);
                state.apply_slashing(&[evidence], 500_000);
            }
        }
        let alone: Vec<_> = validators
            .iter()
            .map(|validator| validator_profile(&state, validator).unwrap())
            .collect();
        assert_eq!(alone[3]["slashCount"], 1);
        assert_ne!(alone[4]["pendingDelegationExit"], 0);
        assert_eq!(alone[5]["pendingSelfExit"].as_array().unwrap().len(), 5);
        assert_eq!(validator_profiles(&state, 100), alone);
        assert_eq!(validator_profiles(&state, 4), alone[..4]);
    }

    /// A suspended validator was a validator with `active: false` and no
    /// reason: nothing told its operator that it stays out until it asks.
    #[test]
    fn a_profile_tells_a_suspension_and_when_it_ends() {
        let validator = Address::from([0x61; 32]);
        let mut state = AccountState::new();
        state.add_validator(validator, 10_000);
        let params = *state.registry.params();
        for epoch in 0..params.liveness_max_missed_epochs {
            state
                .liveness
                .record_epoch(epoch, &[validator], |_| false, &params);
        }
        let profile = validator_profile(&state, &validator).unwrap();
        assert_eq!(profile["missedEpochs"], params.liveness_max_missed_epochs);
        assert_eq!(profile["suspended"], true);
        assert!(profile["resumeEpoch"].is_null());
        state.liveness.request_resume(&validator, 40);
        let profile = validator_profile(&state, &validator).unwrap();
        assert_eq!(profile["suspended"], true);
        assert_eq!(profile["resumeEpoch"], 41);
    }

    /// The operator of a work-lane member reads which slots its keys sign and
    /// from where the next era has to start.
    #[test]
    fn a_work_member_reads_its_eras_and_its_exit() {
        use crate::consensus::ldf::lanes::WorkHandover;
        use crate::consensus::ldf::sig::LaneSigner;
        use budlum_budl::lms::LmsHeight;
        let member = Address::from([0x63; 32]);
        let mut state = AccountState::new();
        assert!(work_member_profile(&state, &member).is_none());
        let key = LaneSigner::lms(LmsHeight::H5, [0x51; 32], [1; 16]).key();
        let next = LaneSigner::lms_in_era(LmsHeight::H5, [0x52; 32], [2; 16], 16, None).key();
        let lane = &mut state.settlement.work_lane;
        lane.register(
            member.0,
            20_000,
            key,
            [7; 32],
            3,
            &crate::consensus::ldf::lanes::LaneSet::new(crate::consensus::ldf::sig::Lane::A),
        )
        .unwrap();
        lane.next_keys.insert(
            member.0,
            vec![WorkHandover {
                key: next.clone(),
                standby: None,
            }],
        );
        let profile = work_member_profile(&state, &member).unwrap();
        assert_eq!(profile["status"], "member");
        assert_eq!(profile["bond"], 20_000);
        assert_eq!(profile["onCommittee"], false);
        assert_eq!(profile["key"]["eraEnd"], 16);
        assert_eq!(profile["nextEras"][0]["key"]["eraStart"], 16);
        assert_eq!(
            profile["nextEras"][0]["key"]["digest"],
            format!("0x{}", hex::encode(next.digest()))
        );
        assert_eq!(profile["hcleCommitment"], format!("0x{}", "07".repeat(32)));

        assert!(state.settlement.work_lane.exit(&member.0, 90));
        let profile = work_member_profile(&state, &member).unwrap();
        assert_eq!(profile["status"], "exiting");
        assert_eq!(profile["releaseEpoch"], 90);
    }
}
