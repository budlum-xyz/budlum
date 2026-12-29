//! A long random history of the doors that give a validator or a work-lane
//! member its seat and its keys, across epochs, lane hand-overs and slashes.
//!
//! What the doors promise one by one has to hold for whatever order they are
//! used in: no unit is made or lost, a refused transaction writes nothing, one
//! signer sits behind one bonded member, a dust bond holds nobody's key, and
//! a key the lanes seated stays on record while a bond answers for it.
//!
//! The same members vote on proposals meanwhile. A ballot weighs what its
//! voter holds and never more than it still holds: a stake that voted and
//! then left, to be bonded again behind another name, would vote twice.

use std::collections::BTreeMap;

use crate::consensus::ldf::lane_tx::{lane_keys, prospective_sets, LaneTx};
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::{BudlRow, Lane, LaneKey};
use crate::consensus::ldf::work_key::{lms_identifier, standby_param};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{
    ConsensusKeyRegistration, Transaction, TransactionType, DEFAULT_CHAIN_ID,
};
use crate::execution::executor::Executor;
use crate::validators::{
    LeaderCommitment, SeatFields, ValidatorClass, ValidatorRegistration, ValidatorTx,
};

/// Members that bond what a seat asks for, and accounts that never bond more
/// than dust and register the keys of the others.
const MEMBERS: u64 = 7;
const SQUATTERS: u64 = 2;
const PRODUCER: Address = Address([0x90; 32]);
const FUNDS: u64 = 50_000_000;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }
}

fn address(n: u64) -> Address {
    Address([1 + n as u8; 32])
}

/// A lane A key of `signer`. No history signs with it, so the root is only a
/// name for the tree of that era.
fn lane_a(signer: u8, era_start: u64) -> LaneKey {
    LaneKey::Budl {
        row: BudlRow::TestFast,
        param: [signer; 16],
        root: crate::core::hash::hash_fields_bytes(&[&[signer], &era_start.to_le_bytes()]),
        window: LdfParams::lane_a_window(DEFAULT_CHAIN_ID),
        era_start,
    }
}

/// A 32-leaf LMS key that names `who` and its era, in the RFC 8554
/// encoding: the tree's type, the one-time type, the identifier, the root.
fn lms(who: &Address, seed: u8, era_start: u64) -> LaneKey {
    let mut public_key = Vec::with_capacity(56);
    public_key.extend(5u32.to_be_bytes());
    public_key.extend(4u32.to_be_bytes());
    public_key.extend(lms_identifier(&who.0, era_start, &[seed; 32]));
    public_key.extend(crate::core::hash::hash_fields_bytes(&[
        &who.0,
        &[seed],
        &era_start.to_le_bytes(),
    ]));
    LaneKey::Lms {
        public_key,
        era_start,
    }
}

/// The BUDL spare of a work-lane member, which counts blocks as the lane does.
fn work_standby(who: &Address, seed: u8, era_start: u64) -> LaneKey {
    let LaneKey::Budl { row, root, .. } = lane_a(seed, era_start) else {
        unreachable!("a lane A key")
    };
    LaneKey::Budl {
        row,
        param: standby_param(&who.0, &[seed; 32]),
        root,
        window: 1,
        era_start,
    }
}

struct Person {
    who: Address,
    /// The BLS keys it votes with in turn, each with its proof of possession.
    bls: Vec<(Vec<u8>, Vec<u8>)>,
    /// How many lane A signers it has made: each is a new seed.
    signers: u8,
}

struct History {
    dice: Dice,
    state: AccountState,
    people: Vec<Person>,
    height: u64,
    /// Every key a lane seated: whose, on which lane, and the last epoch it
    /// was the member's there.
    seated: BTreeMap<(Address, bool, LaneKey), u64>,
    /// Every BLS key an active validator could vote with, and until when.
    voted: BTreeMap<(Address, Vec<u8>), u64>,
    /// How often a key it could vote with was no longer the row's.
    rekeyed: u32,
    taken: BTreeMap<String, u32>,
    /// The proposals two thirds of both lanes carried.
    passed: std::collections::BTreeSet<u64>,
}

/// Every open tally is the sum of its ballots, and no ballot weighs more
/// than its voter holds in that lane by now.
pub(super) fn ballots_are_backed(state: &AccountState, step: u32) {
    for proposal in state.governance.active_proposals() {
        let (mut lane_a, mut lane_b) = ([0u64; 2], [0u128; 2]);
        for (voter, vote_for) in &proposal.voters {
            let (stake, bond) = state.governance_weights_of(voter);
            let cast = proposal.vote_weight_of(voter);
            let cast_b = proposal.lane_b_weights.get(voter).copied().unwrap_or(0);
            assert!(
                cast <= stake && cast_b <= bond,
                "step {step}: {voter} holds {stake} and {bond}, and its ballot on proposal \
                 {} weighs {cast} and {cast_b}",
                proposal.id
            );
            lane_a[usize::from(*vote_for)] += cast;
            lane_b[usize::from(*vote_for)] += cast_b;
        }
        assert_eq!(
            (lane_a, lane_b),
            (
                [proposal.votes_against, proposal.votes_for],
                [proposal.lane_b_against, proposal.lane_b_for]
            ),
            "step {step}: the tally of proposal {} is not the sum of its ballots",
            proposal.id
        );
    }
}

impl History {
    fn new(seed: u64) -> Self {
        let mut state = AccountState::new();
        let people = (0..MEMBERS + SQUATTERS)
            .map(|n| {
                let who = address(n);
                state.add_balance(&who, FUNDS);
                let bls = (0..3).map(|_| {
                    let bls = crate::crypto::primitives::BlsKeypair::generate().expect("a key");
                    let pop = bls.generate_pop(DEFAULT_CHAIN_ID, &who);
                    (bls.public_key.clone(), pop)
                });
                Person {
                    who,
                    bls: bls.collect(),
                    signers: 0,
                }
            })
            .collect();
        // Shorter than any network's window, for a history to see many end.
        let mut params = *state.registry.params();
        params.unbonding_epochs = 12;
        state.registry.set_params(params);
        state.current_block_height = 1;
        Self {
            dice: Dice(seed | 1),
            state,
            people,
            height: 1,
            seated: BTreeMap::new(),
            voted: BTreeMap::new(),
            rekeyed: 0,
            taken: BTreeMap::new(),
            passed: std::collections::BTreeSet::new(),
        }
    }

    /// The lane A signer of member `n` that is in use: its number is its own.
    fn signer(&self, n: u64) -> u8 {
        n as u8 * 20 + self.people[n as usize].signers % 20
    }

    fn send(&mut self, n: u64, amount: u64, kind: TransactionType) -> Result<(), String> {
        self.send_with(n, amount, 1, Vec::new(), kind)
    }

    fn send_with(
        &mut self,
        n: u64,
        amount: u64,
        fee: u64,
        data: Vec<u8>,
        kind: TransactionType,
    ) -> Result<(), String> {
        let who = self.people[n as usize].who;
        let name = format!("{kind:?}");
        let name = name
            .trim_start_matches("Lane(")
            .trim_start_matches("Validator(");
        let end = name.find([' ', '(', '{', ')']).unwrap_or(name.len());
        let name = name[..end].to_string();
        let nonce = self.state.get_nonce(&who);
        let tx = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            amount,
            fee,
            nonce,
            data,
            DEFAULT_CHAIN_ID,
            kind,
        );
        let before = self.state.calculate_state_root();
        match Executor::apply_block_checked(&mut self.state, &[tx], Some(&PRODUCER)) {
            Ok(()) => {
                *self.taken.entry(name).or_default() += 1;
                Ok(())
            }
            Err(refusal) => {
                assert_eq!(
                    self.state.calculate_state_root(),
                    before,
                    "a refused {name} wrote state: {refusal}"
                );
                Err(refusal.to_string())
            }
        }
    }

    fn slot(&self) -> u64 {
        self.height / LdfParams::lane_a_window(DEFAULT_CHAIN_ID)
    }

    fn registration(&self, n: u64, lane_key: &LaneKey) -> ConsensusKeyRegistration {
        let person = &self.people[n as usize];
        let (bls_key, bls_pop) = &person.bls[(self.height / 40 % 3) as usize];
        ConsensusKeyRegistration {
            scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
            bls_public_key: bls_key.clone(),
            pop_signature: bls_pop.clone(),
            lane_key: lane_key.to_bytes(),
            hcle_commitment: [7; 32],
            hcle_length: 1_024,
        }
    }

    fn step(&mut self, may_slash: bool) {
        // An account below the floor copies whatever key it can see, before
        // or after its owner registered it, and announces eras on it.
        if self.dice.roll(6) == 0 {
            return self.squat();
        }
        let n = self.dice.roll(MEMBERS);
        if self.dice.roll(4) == 0 {
            return self.govern(n);
        }
        let who = self.people[n as usize].who;
        let floor = self.state.full_validator_stake_floor(DEFAULT_CHAIN_ID);
        match self.dice.roll(22) {
            // The others come in through the directory.
            0..3 if n >= 4 => self.directory(n),
            0..3 => {
                let amount = floor / 2 + self.dice.roll(floor * 2);
                let _ = self.send(n, amount, TransactionType::Stake);
            }
            3 | 4 => {
                let held = self.state.get_validator(&who).map_or(1, |v| v.stake);
                let amount = 1 + self.dice.roll(held);
                let _ = self.send(n, amount, TransactionType::Unstake);
            }
            5..8 => self.register_keys(n),
            8..11 => {
                let current = self.state.get_validator(&who);
                let Some(LaneKey::Budl { param, .. }) =
                    current.and_then(|v| LaneKey::from_bytes(&v.lane_key).ok())
                else {
                    return;
                };
                let start = self.slot() + 1 + self.dice.roll(8);
                let next_standby = (self.dice.roll(2) == 0)
                    .then(|| lms(&who, 0x60 + self.dice.roll(3) as u8, start));
                let next_key = lane_a(param[0], start);
                let hand = LaneTx::HandoverLaneA {
                    next_key,
                    next_standby,
                };
                let _ = self.send(n, 0, TransactionType::Lane(hand));
            }
            11 => {
                let work = &self.state.settlement.work_lane;
                let seed = 0x70 + self.dice.roll(3) as u8;
                let key = if work.members.contains_key(&who.0) {
                    work_standby(&who, seed, self.height)
                } else {
                    lms(&who, seed, self.slot())
                };
                let _ = self.send(n, 0, TransactionType::Lane(LaneTx::SetStandby { key }));
            }
            12 | 13 => {
                let join = LaneTx::RegisterWork {
                    key: lms(&who, self.dice.roll(4) as u8, self.height),
                    hcle_commitment: [3; 32],
                };
                let bond = 10_000 + self.dice.roll(40_000);
                let _ = self.send(n, bond, TransactionType::Lane(join));
            }
            14 => {
                let step = if self.dice.roll(2) == 0 {
                    LaneTx::ExitWork
                } else {
                    LaneTx::RefreshWorkHcle {
                        hcle_commitment: [4; 32],
                    }
                };
                let _ = self.send(n, 0, TransactionType::Lane(step));
            }
            15 => {
                let _ = self.send(n, 0, TransactionType::Lane(LaneTx::WithdrawWork));
            }
            16 | 17 => {
                let work = &self.state.settlement.work_lane;
                let ahead = work.next_keys.get(&who.0).and_then(|eras| eras.last());
                let last = ahead
                    .map(|era| era.key.era_end())
                    .or_else(|| work.members.get(&who.0).map(|m| m.key.era_end()));
                let start = last.map_or(self.height + 1, |end| end.max(self.height + 1));
                let hand = LaneTx::HandoverLaneB {
                    next_key: lms(&who, self.dice.roll(4) as u8, start),
                    next_standby: (self.dice.roll(2) == 0)
                        .then(|| work_standby(&who, 0x30 + self.dice.roll(3) as u8, start)),
                };
                let _ = self.send(n, 0, TransactionType::Lane(hand));
            }
            18 => {
                let ratio = 1 + self.dice.roll(200_000);
                if may_slash && self.dice.roll(20) == 0 {
                    self.state.slash_validator(&who, ratio, "random history");
                }
            }
            _ => self.directory(n),
        }
    }

    /// Open a proposal, or vote on one that is open or is not.
    fn govern(&mut self, n: u64) {
        use crate::core::governance::ProposalType;
        let who = self.people[n as usize].who;
        let next = self.state.governance.next_proposal_id;
        if self.dice.roll(6) == 0 {
            let mut data = (10 + self.dice.roll(8)).to_le_bytes().to_vec();
            let address = address(self.dice.roll(MEMBERS));
            let proposal = ProposalType::WhitelistVerifier { address };
            data.extend(serde_json::to_vec(&proposal).expect("a proposal"));
            let fee = self.state.required_governance_proposal_fee(&who);
            if self
                .send_with(n, 0, fee, data, TransactionType::Vote)
                .is_ok()
            {
                *self.taken.entry("Propose".into()).or_default() += 1;
            }
            return;
        }
        let id = next.saturating_sub(1 + self.dice.roll(5));
        let mut data = vec![u8::from(self.dice.roll(5) > 0)];
        data.extend(id.to_le_bytes());
        let _ = self.send_with(n, 0, 1, data, TransactionType::Vote);
    }

    /// Register consensus keys, mostly with the signer at hand and now and
    /// then with a new one. A key a member made itself is never refused as
    /// somebody else's.
    fn register_keys(&mut self, n: u64) {
        if self.dice.roll(3) == 0 {
            self.people[n as usize].signers += 1;
        }
        let key = lane_a(self.signer(n), self.slot());
        let registration = self.registration(n, &key);
        let kind = TransactionType::RegisterConsensusKeys(registration);
        if let Err(refusal) = self.send(n, 0, kind) {
            assert!(
                !refusal.contains("another validator holds"),
                "a key is held against the member that made it: {refusal}"
            );
        }
    }

    fn directory(&mut self, n: u64) {
        let who = self.people[n as usize].who;
        let seat = SeatFields {
            lane_key: lane_a(self.signer(n), self.slot()).to_bytes(),
            leader_commitment: LeaderCommitment {
                commitment: [7; 32],
                length: 1_024,
            },
        };
        let floor = self.state.full_validator_stake_floor(DEFAULT_CHAIN_ID);
        let class = match self.dice.roll(3) {
            0 => ValidatorClass::Full,
            1 => ValidatorClass::Mobile,
            _ => ValidatorClass::MobileOpportunistic,
        };
        let seat = class.holds_seat().then_some(seat);
        let (amount, step) = match self.dice.roll(6) {
            0..3 => {
                let person = &self.people[n as usize];
                let register = ValidatorRegistration {
                    owner: who,
                    class,
                    operator_key: vec![n as u8 + 1; 64],
                    bls_key: person.bls[0].0.clone(),
                    bls_pop: person.bls[0].1.clone(),
                    seat,
                    custody_quota_bytes: 1 << 30,
                    relay_offer: None,
                    gateway_offer: None,
                    peer_id: [n as u8 + 1; 32],
                };
                let amount = floor + self.dice.roll(floor);
                (amount, ValidatorTx::Register(Box::new(register)))
            }
            3 => (
                0,
                ValidatorTx::ChangeClass {
                    new_class: class,
                    seat,
                },
            ),
            4 => {
                let new_operator_key = vec![0x80 | (n as u8) << 3 | self.dice.roll(8) as u8; 64];
                (0, ValidatorTx::RotateOperatorKey { new_operator_key })
            }
            _ => (0, ValidatorTx::Leave),
        };
        let _ = self.send(n, amount, TransactionType::Validator(step));
    }

    fn squat(&mut self) {
        let n = MEMBERS + self.dice.roll(SQUATTERS);
        let who = self.people[n as usize].who;
        let victim = self.dice.roll(MEMBERS);
        // The key it registered last, or the one it is about to.
        let signer = victim as u8 * 20
            + (self.people[victim as usize].signers + self.dice.roll(2) as u8) % 20;
        let bonded = self.state.get_validator(&who).is_some();
        if !bonded {
            let _ = self.send(n, 1, TransactionType::Stake);
            return;
        }
        if self.dice.roll(2) == 0 {
            let registration = self.registration(n, &lane_a(signer, self.slot()));
            let _ = self.send(n, 0, TransactionType::RegisterConsensusKeys(registration));
            return;
        }
        let current = self.state.get_validator(&who);
        let Some(LaneKey::Budl { param, .. }) =
            current.and_then(|v| LaneKey::from_bytes(&v.lane_key).ok())
        else {
            return;
        };
        let start = self.slot() + 1 + self.dice.roll(8);
        let hand = LaneTx::HandoverLaneA {
            next_key: lane_a(param[0], start),
            next_standby: Some(lms(&who, 0x60, start)),
        };
        if self.send(n, 0, TransactionType::Lane(hand)).is_ok() {
            *self.taken.entry("Squat".into()).or_default() += 1;
        }
    }

    /// What a block does to the lanes and at an epoch boundary. The checkpoint
    /// that commits the next sets is final when they take over.
    fn next_block(&mut self) {
        self.height += 1;
        self.state.current_block_height = self.height;
        let height = self.height;
        if let Some(sets) = prospective_sets(&self.state, DEFAULT_CHAIN_ID, height) {
            self.state.settlement.ldf.pending_sets = Some(sets);
        }
        self.state.settlement.ldf.final_height = height - 1;
        self.state
            .settlement
            .ldf
            .maybe_rotate(height, DEFAULT_CHAIN_ID);
        let epoch_blocks = LdfParams::for_chain(DEFAULT_CHAIN_ID).epoch_blocks();
        if height.is_multiple_of(epoch_blocks) {
            // The sets that left have no open checkpoint from here on.
            self.state.settlement.ldf.retired_sets = None;
            let epoch = height / epoch_blocks;
            crate::consensus::ldf::lane_tx::execute_matured_slashes(&mut self.state, epoch);
            crate::consensus::ldf::lane_tx::promote_lane_handovers(&mut self.state, height, epoch);
            self.state
                .advance_epoch(u128::from(height), DEFAULT_CHAIN_ID);
            assert_eq!(self.state.epoch_index, epoch);
            self.passed.extend(
                self.state
                    .governance
                    .proposals
                    .iter()
                    .filter(|p| p.status == crate::core::governance::ProposalStatus::Passed)
                    .map(|p| p.id),
            );
        }
        for (who, row) in self.state.validators.iter().filter(|(_, v)| v.active) {
            let key = (*who, row.bls_public_key.clone());
            self.voted.insert(key, self.state.epoch_index);
        }
        let ldf = &self.state.settlement.ldf;
        for (set, is_lane_a) in [(&ldf.lane_a, true), (&ldf.committee, false)] {
            for member in set.members.values() {
                // The next era's key signs for no slot of this seat.
                for key in std::iter::once(&member.key).chain(&member.standby) {
                    let row = (Address(member.id), is_lane_a, key.clone());
                    self.seated.insert(row, self.state.epoch_index);
                }
            }
        }
    }

    /// Whether a bond still answers for what `who` signed on the lane: stake
    /// or a bond in place, or on its way out.
    fn is_bonded(&self, who: &Address, is_lane_a: bool) -> bool {
        if is_lane_a {
            let stake = self.state.get_validator(who).map_or(0, |v| v.stake);
            let mut leaving = self.state.unbonding_queue.iter();
            stake > 0 || leaving.any(|entry| entry.address == *who)
        } else {
            let work = &self.state.settlement.work_lane;
            work.key_of(&who.0).is_some()
        }
    }

    fn check(&mut self, step: u32) {
        let state = &self.state;
        assert_eq!(
            state.total_bud_committed() + u128::from(state.burned_total),
            u128::from(FUNDS) * u128::from(MEMBERS + SQUATTERS),
            "step {step}: money was made or lost"
        );
        self.one_signer_one_member(step);
        ballots_are_backed(state, step);
        // What it signed in the last epoch it was seated in is evidence for
        // one window.
        let window = state.registry.params().unbonding_epochs;
        let epoch = state.epoch_index;
        self.seated.retain(|_, last| *last + window > epoch);
        for ((who, is_lane_a, key), last) in &self.seated {
            let lane = if *is_lane_a { Lane::A } else { Lane::B };
            let on_record = lane_keys(state, lane, &who.0);
            assert!(
                self.is_bonded(who, *is_lane_a),
                "step {step}: {who} was seated on {lane:?} in epoch {last}, and in {epoch} no \
                 bond answers for it"
            );
            assert!(
                on_record.contains(key),
                "step {step}: {who} was seated on {lane:?} with a key the record lost: {key:?}, \
                 last in epoch {last} of {epoch}, not in {on_record:?}"
            );
        }
        self.voted.retain(|_, last| *last + window > epoch);
        for ((who, key), last) in &self.voted {
            let past = state.settlement.ldf.past_bls_keys.get(&who.0);
            let is_current = state.validators[who].bls_public_key == *key;
            self.rekeyed += u32::from(!is_current);
            assert!(
                is_current || past.is_some_and(|kept| kept.iter().any(|past| past.key == *key)),
                "step {step}: {who} voted in epoch {last} with a key the record lost"
            );
        }
        for record in state.validator_directory.iter() {
            assert!(
                !record.class.holds_seat() || state.get_validator(&record.owner).is_some(),
                "step {step}: a Full record without a validator behind it"
            );
        }
    }

    /// No two bonded members name one signer, and no member sits in both
    /// lanes of one epoch.
    fn one_signer_one_member(&self, step: u32) {
        let state = &self.state;
        let ldf = &state.settlement.ldf;
        let work = &state.settlement.work_lane;
        let validator = crate::registry::role::roles::VALIDATOR;
        let mut held: Vec<(Address, LaneKey)> = Vec::new();
        for (who, row) in state.validators.iter() {
            if state.registry.get(who, validator).is_none() {
                continue;
            }
            held.extend(LaneKey::from_bytes(&row.lane_key).map(|key| (*who, key)));
            for map in [
                &ldf.lane_a_next,
                &ldf.lane_a_standby,
                &ldf.lane_a_next_standby,
            ] {
                held.extend(map.get(&who.0).map(|key| (*who, key.clone())));
            }
        }
        for (id, member) in &work.members {
            let keys = std::iter::once(&member.key).chain(&member.standby);
            held.extend(keys.map(|key| (Address(*id), key.clone())));
        }
        for (id, exit) in &work.exits {
            held.push((Address(*id), exit.key.clone()));
        }
        for (id, eras) in &work.next_keys {
            let keys = eras
                .iter()
                .flat_map(|era| std::iter::once(&era.key).chain(&era.standby));
            held.extend(keys.map(|key| (Address(*id), key.clone())));
        }
        for (at, (who, key)) in held.iter().enumerate() {
            let twin = held[..at]
                .iter()
                .find(|(other, k)| other != who && k.same_signer(key));
            assert!(
                twin.is_none(),
                "step {step}: {who} and {} hold one signer",
                twin.map(|(other, _)| other.to_string()).unwrap_or_default()
            );
        }
        let both = |a: &LaneSet, b: &LaneSet| a.members.keys().any(|id| b.get(id).is_some());
        assert!(
            !both(&ldf.lane_a, &ldf.committee),
            "step {step}: one member sits in both lanes"
        );
    }
}

#[test]
fn a_random_history_of_seats_and_lane_keys_keeps_the_money_and_the_evidence() {
    let steps: u32 = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(2_000);
    let mut taken = BTreeMap::<String, u32>::new();
    let mut seeds = Dice(0x5851_F42D_4C95_7F2D ^ super::random_history::salt());
    for _ in 0..6 {
        let mut history = History::new(seeds.roll(u64::MAX));
        for step in 0..steps {
            history.step(step > steps / 2);
            history.next_block();
            history.check(step);
        }
        *taken.entry("Passed".into()).or_default() += history.passed.len() as u32;
        *taken.entry("Rekeyed".into()).or_default() += history.rekeyed;
        for (name, count) in history.taken {
            *taken.entry(name).or_default() += count;
        }
    }
    println!("{taken:?}");
    for name in [
        "Stake",
        "Unstake",
        "RegisterConsensusKeys",
        "HandoverLaneA",
        "SetStandby",
        "RegisterWork",
        "ExitWork",
        "WithdrawWork",
        "HandoverLaneB",
        "Register",
        "ChangeClass",
        "RotateOperatorKey",
        "Leave",
        "Squat",
        "Propose",
        "Vote",
        "Rekeyed",
    ] {
        assert!(taken.get(name).is_some_and(|n| *n > 5), "{name}: {taken:?}");
    }
}
