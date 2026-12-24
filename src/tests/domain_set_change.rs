//! A quorum domain changes its signer set end to end: the current set signs
//! on its own machines, the settlement door takes the change, and from then
//! on only the next set finalizes the domain's blocks.

use std::path::PathBuf;

use crate::chain::finality::ValidatorEntry;
use crate::chain::genesis::testnet_genesis;
use crate::chain::genesis_ceremony::fixtures::seat_echo_domains;
use crate::consensus::ldf::sig::{BudlRow, LaneKey};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::transaction::{Transaction, TransactionType};
use crate::crypto::scheme::{SchemeId, SchemeStatus, SchemeStatusRegistry, TransitionSource};
use crate::domain::finality_adapter::{domain_checkpoint_lane_message, PoAAuthorityKey};
use crate::domain::follow::HubDomain;
use crate::domain::plugin::default_domain;
use crate::domain::producer::{
    combine_bft_commitment, combine_poa_commitment, sign_bft_share, sign_poa_shares,
    QuorumBlockSpec,
};
use crate::domain::quorum_keys::{
    bft_members, bft_validator_set_hash, generate_bft, generate_poa, poa_authority_keys,
    DomainQuorumRecord, GeneratedBftSet, QuorumKeys,
};
use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainStatus};
use crate::domain::VerifiedDomainCommitment;
use crate::settlement::domains::{
    execute_settlement_tx, register_domain, SettlementTx, SettlementTxContext,
};
use crate::settlement::set_rotation::{DomainSetChange, SetApproval, SetChangePlan, SignerSet};

const POA: u32 = 4;
const BFT: u32 = 40;

fn testnet() -> u64 {
    Network::Testnet.chain_id().value()
}

fn devnet() -> u64 {
    Network::Devnet.chain_id().value()
}

fn send(state: &mut AccountState, chain_id: u64, tx: SettlementTx) -> Result<(), String> {
    execute_settlement_tx(
        state,
        &SettlementTxContext {
            sender: Address::from([0xCA; 32]),
            chain_id,
            fee: 0,
            bls: crate::cross_domain::external::intake::IntakeState::production_bls,
        },
        &tx,
    )
    .map_err(|e| e.to_string())
}

fn change(state: &mut AccountState, chain_id: u64, change: DomainSetChange) -> Result<(), String> {
    send(
        state,
        chain_id,
        SettlementTx::ChangeSignerSet(Box::new(change)),
    )
}

fn domain(state: &AccountState, id: u32) -> ConsensusDomain {
    state.settlement.domains.get(id).cloned().expect("a domain")
}

fn block(domain: &ConsensusDomain, hash: u8) -> QuorumBlockSpec {
    QuorumBlockSpec {
        domain: domain.clone(),
        height: domain.last_committed_height + 1,
        block_hash: [hash; 32],
        parent_hash: domain.last_committed_hash,
        state_root: [3; 32],
        tx_root: [4; 32],
        event_root: [5; 32],
        timestamp_ms: 1_800_000_000_000,
        sequence: domain.last_committed_height + 1,
        producer: None,
        hub_echo: None,
        echo_header: None,
        delivered: Vec::new(),
        sent: Vec::new(),
    }
}

/// The domain as a signer's machine learns it from the hub.
fn hub_view(state: &AccountState, id: u32) -> HubDomain {
    HubDomain {
        record: domain(state, id),
        set_changes: state.settlement.domains.signer_set_changes(id),
        class: crate::crypto::facts::QuantumClass::Classical,
        admitted: state.poa_admission(id),
        schemes: state.scheme_registry.clone(),
        zk_state: None,
    }
}

/// The machines of a `PoA` set: two authorities on each, with their record.
struct PoaSet {
    dir: tempfile::TempDir,
    files: Vec<PathBuf>,
    record: DomainQuorumRecord,
}

impl PoaSet {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut record = DomainQuorumRecord::default();
        let mut files = Vec::new();
        for machine in 0..2 {
            let (keys, part) = generate_poa(2, testnet()).expect("keys");
            let file = dir.path().join(format!("{machine}.json"));
            keys.write_new(&file, None).expect("writes");
            files.push(file);
            record.merge(part).expect("one chain");
        }
        Self { dir, files, record }
    }

    fn authorities(&self) -> Vec<PoAAuthorityKey> {
        poa_authority_keys(&self.record.poa_authority_keys).expect("keys")
    }

    fn build(&self, domain: &ConsensusDomain, hash: u8) -> VerifiedDomainCommitment {
        self.build_in(&SchemeStatusRegistry::genesis(), domain, hash)
    }

    fn build_in(
        &self,
        schemes: &SchemeStatusRegistry,
        domain: &ConsensusDomain,
        hash: u8,
    ) -> VerifiedDomainCommitment {
        let spec = block(domain, hash);
        let mut signatures = Vec::new();
        for file in &self.files {
            let pairs = QuorumKeys::load(file)
                .expect("loads")
                .authority_keypairs()
                .expect("seeds");
            signatures.extend(
                sign_poa_shares(schemes, &spec, &self.authorities(), &pairs).expect("signs"),
            );
        }
        combine_poa_commitment(schemes, &spec, &self.authorities(), &signatures).expect("combines")
    }

    fn sign_change(&self, plan: &SetChangePlan) -> Vec<SetApproval> {
        self.files
            .iter()
            .map(|file| plan.sign(file).expect("signs"))
            .collect()
    }
}

fn poa_hub(set: &PoaSet) -> AccountState {
    let mut genesis = testnet_genesis();
    seat_echo_domains(&mut genesis, set.record.clone()).expect("seats");
    genesis.build_state()
}

/// Admit every authority of `set` to the domain. The set the genesis names is
/// admitted from the start; one that takes over later applies first.
fn admit(state: &mut AccountState, set: &PoaSet) {
    let admin = Address::from([0xAD; 32]);
    state.poa_onboarding.add_admin(POA, admin);
    for key in set.authorities() {
        state
            .poa_onboarding
            .submit_application(POA, key.authority, [1; 32], 0)
            .expect("applies");
        state
            .poa_onboarding
            .approve(POA, admin, key.authority, 0, 1_000)
            .expect("admits");
    }
}

fn poa_plan(state: &AccountState, from: &PoaSet, to: &PoaSet) -> SetChangePlan {
    SetChangePlan::new(testnet(), hub_view(state, POA), &from.record, &to.record)
        .expect("a plan the hub takes")
}

#[test]
fn a_poa_domain_follows_the_set_its_quorum_named() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    admit(&mut state, &new);
    let before = domain(&state, POA);
    let roots = |state: &AccountState| {
        (
            state.settlement.domains.root(),
            state.settlement.domains.progress_root(),
        )
    };
    let first_roots = roots(&state);

    let plan = poa_plan(&state, &old, &new);
    let shares = old.sign_change(&plan);
    // Two of four authorities are no quorum, and the machine that collects
    // the shares learns it before it pays a fee.
    let half = plan
        .clone()
        .complete(shares[..1].to_vec())
        .expect_err("half of the set");
    assert!(half.contains("it takes 3"), "{half}");
    let signed = plan.complete(shares).expect("a quorum");
    change(&mut state, testnet(), signed).expect("the hub takes it");
    let after = domain(&state, POA);
    assert_ne!(after.validator_set_hash, before.validator_set_hash);
    assert_eq!(state.settlement.domains.signer_set_changes(POA), 1);
    assert_ne!(roots(&state).0, first_roots.0);
    assert_ne!(roots(&state).1, first_roots.1);

    // The set that left finalizes nothing, the next one does.
    let refused = send(
        &mut state,
        testnet(),
        SettlementTx::SubmitCommitment(Box::new(old.build(&before, 0xA1))),
    );
    assert!(refused.is_err(), "the old set still signs");
    let built = new.build(&after, 0xA2);
    send(
        &mut state,
        testnet(),
        SettlementTx::SubmitCommitment(Box::new(built)),
    )
    .expect("the next set finalizes a block");
    assert_eq!(domain(&state, POA).last_committed_height, 1);
    drop((old.dir, new.dir));
}

/// The day the hub stops verifying Ed25519 stands in the genesis. From then on
/// it refuses an authority signature that still carries that half, and a
/// domain whose machines ask the hub before they sign goes on.
#[test]
fn a_poa_domain_goes_on_after_ed25519_is_cut_off() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    admit(&mut state, &new);
    let early_plan = poa_plan(&state, &old, &new);
    for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
        state
            .scheme_registry
            .transition_scheme(SchemeId::ED25519, to, TransitionSource::ProtocolCutoff)
            .expect("the cutoff");
    }
    let mut submit = |built| {
        send(
            &mut state,
            testnet(),
            SettlementTx::SubmitCommitment(Box::new(built)),
        )
    };
    let record = early_plan.domain.clone();
    let refused = submit(old.build(&record, 0xA1)).expect_err("both halves signed");
    assert!(
        refused.contains("signature verification failed"),
        "{refused}"
    );
    let schemes = SchemeStatusRegistry::with_disabled(&[SchemeId::ED25519.0]).expect("listed");
    submit(old.build_in(&schemes, &record, 0xA1)).expect("the living half finalizes");
    assert_eq!(domain(&state, POA).last_committed_height, 1);

    // The set changes too, also under a plan written before the cutoff: the
    // machine that sends it asks the hub again and learns what is missing.
    let stale = early_plan
        .clone()
        .refreshed(hub_view(&state, POA))
        .expect("the same change");
    assert!(stale.complete(old.sign_change(&early_plan)).is_err());
    let plan = poa_plan(&state, &old, &new);
    let signed = plan
        .clone()
        .complete(old.sign_change(&plan))
        .expect("a quorum of living halves");
    change(&mut state, testnet(), signed).expect("the hub takes it");
    let next = domain(&state, POA);
    send(
        &mut state,
        testnet(),
        SettlementTx::SubmitCommitment(Box::new(new.build_in(&schemes, &next, 0xA2))),
    )
    .expect("the next set finalizes a block");
}

/// The hub refuses a change that carries the signature of an authority it does
/// not admit, so the machine that collects the signatures leaves it out.
#[test]
fn a_revoked_authority_does_not_spoil_a_set_change() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    admit(&mut state, &new);
    let early = poa_plan(&state, &old, &new);
    let shares = old.sign_change(&early);
    let revoked = old.authorities()[0].authority;
    let admin = Address::from([0xAD; 32]);
    state
        .poa_onboarding
        .revoke(POA, admin, revoked, 1, "left")
        .expect("revokes");
    let spoiled = early.clone().complete(shares.clone()).expect("four signed");
    assert!(change(&mut state, testnet(), spoiled).is_err());

    let plan = early
        .refreshed(hub_view(&state, POA))
        .expect("the same change");
    let again = plan.clone();
    let signed = plan.complete(shares).expect("three still count");
    assert_eq!(signed.approval.len(), 3);
    change(&mut state, testnet(), signed).expect("the hub takes it");

    // A plan is for one change of one domain: the hub counts one more now.
    assert!(again.refreshed(hub_view(&state, POA)).is_err());
}

/// A revocation counts from its place in the block: a commitment in front of
/// it stands, one behind it that carries the revoked signature is refused.
/// Neither freezes the domain, and the three that stay finalize the next one.
#[test]
fn a_revocation_counts_from_its_place_in_the_block() {
    let set = PoaSet::new();
    let admin = Address::from([0xAD; 32]);
    let revoked = set.authorities()[0].authority;
    for commitment_first in [true, false] {
        let mut state = poa_hub(&set);
        admit(&mut state, &PoaSet::new());
        let signed = set.build(&domain(&state, POA), 0xA1);
        let commit = |state: &mut AccountState| {
            send(
                state,
                testnet(),
                SettlementTx::SubmitCommitment(Box::new(signed.clone())),
            )
        };
        let revoke = |state: &mut AccountState| {
            let height = state.current_block_height;
            state
                .poa_onboarding
                .revoke(POA, admin, revoked, height, "left")
                .expect("revokes");
        };
        if commitment_first {
            commit(&mut state).expect("four admitted signatures");
            revoke(&mut state);
        } else {
            revoke(&mut state);
            let refused = commit(&mut state).expect_err("one signer is revoked");
            assert!(refused.contains("not admitted"), "{refused}");
        }
        let after = domain(&state, POA);
        assert_eq!(after.last_committed_height, u64::from(commitment_first));
        assert_eq!(after.status, DomainStatus::Active);
    }
}

#[test]
fn a_set_change_is_no_change_a_second_time() {
    let (a, b) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&a);
    admit(&mut state, &b);
    let plan = poa_plan(&state, &a, &b);
    let there = plan.clone().complete(a.sign_change(&plan)).expect("signed");
    change(&mut state, testnet(), there.clone()).expect("a to b");
    let plan = poa_plan(&state, &b, &a);
    let back = plan.clone().complete(b.sign_change(&plan)).expect("signed");
    change(&mut state, testnet(), back).expect("b to a");

    // The set is `a` again, as it was when `a` signed for `b`.
    let replayed = change(&mut state, testnet(), there.clone()).expect_err("replayed");
    assert!(
        replayed.contains("changed its set 2 times"),
        "unexpected: {replayed}"
    );
    let mut renumbered = there;
    renumbered.index = 2;
    let forged = change(&mut state, testnet(), renumbered).expect_err("renumbered");
    assert!(forged.contains("signature"), "unexpected: {forged}");
    assert_eq!(state.settlement.domains.signer_set_changes(POA), 2);
}

#[test]
fn a_change_signed_for_one_hub_or_domain_is_none_for_another() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    admit(&mut state, &new);
    let plan = poa_plan(&state, &old, &new);
    let signed = plan
        .clone()
        .complete(old.sign_change(&plan))
        .expect("signed");
    let before = bincode::serialize(&state.settlement.domains).expect("encodes");
    assert!(change(&mut state, devnet(), signed.clone()).is_err());

    // A set nobody registered, a next set nobody signed, a retired domain.
    let mut stranger = signed.clone();
    stranger.current = stranger.next.clone();
    assert!(change(&mut state, testnet(), stranger)
        .expect_err("a foreign set")
        .contains("not the one domain"));
    let mut swapped = signed.clone();
    swapped.next = SignerSet::Authorities(PoaSet::new().authorities());
    assert!(change(&mut state, testnet(), swapped)
        .expect_err("another next set")
        .contains("signature"));
    let mut unknown = signed.clone();
    unknown.domain_id = 4_000;
    assert!(change(&mut state, testnet(), unknown)
        .expect_err("an unknown domain")
        .contains("Unknown domain"));
    assert_eq!(
        bincode::serialize(&state.settlement.domains).expect("encodes"),
        before,
        "a refused change writes nothing"
    );

    // A frozen domain may replace a stolen key before the vote opens it.
    let frozen = |state: &mut AccountState, status| {
        state
            .settlement
            .domains
            .get_mut(POA)
            .expect("a domain")
            .status = status;
    };
    frozen(&mut state, DomainStatus::Retired);
    assert!(change(&mut state, testnet(), signed.clone()).is_err());
    frozen(&mut state, DomainStatus::Frozen);
    change(&mut state, testnet(), signed).expect("a frozen domain changes its set");
    assert_eq!(domain(&state, POA).status, DomainStatus::Frozen);
}

#[test]
fn commitments_waiting_above_the_tip_leave_with_the_set_that_signed_them() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    // A block two heights above the tip waits for its parent.
    let mut early = domain(&state, POA);
    early.last_committed_height = 1;
    early.last_committed_hash = [0xB1; 32];
    let built = old.build(&early, 0xB2);
    send(
        &mut state,
        testnet(),
        SettlementTx::SubmitCommitment(Box::new(built)),
    )
    .expect("stored");
    assert_eq!(
        state.settlement.commitments.pending_count_above(POA, 0),
        1,
        "the block waits"
    );
    admit(&mut state, &new);
    let plan = poa_plan(&state, &old, &new);
    let signed = plan
        .clone()
        .complete(old.sign_change(&plan))
        .expect("signed");
    change(&mut state, testnet(), signed).expect("the hub takes it");
    assert_eq!(state.settlement.commitments.pending_count_above(POA, 0), 0);
}

#[test]
fn a_permissioned_domain_takes_no_authority_nobody_admitted() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    let make = |state: &AccountState, admitted: bool| {
        let mut view = hub_view(state, POA);
        view.admitted = view.admitted.filter(|_| admitted);
        SetChangePlan::new(testnet(), view, &old.record, &new.record)
    };
    // Whoever writes the plan learns it from the hub's answer; the hub refuses
    // a change all the same.
    let early = make(&state, true).expect_err("nobody admitted them");
    assert!(early.contains("is not admitted"), "{early}");
    let plan = make(&state, false).expect("a plan that never asked");
    let signed = plan
        .clone()
        .complete(old.sign_change(&plan))
        .expect("signed");
    let refusal = change(&mut state, testnet(), signed.clone()).expect_err("nobody admitted them");
    assert!(refusal.contains("is not admitted"), "{refusal}");
    admit(&mut state, &new);
    change(&mut state, testnet(), signed).expect("every member is admitted");
}

/// A BFT set on test keys with its key file. The devnet takes them.
struct BftSet {
    dir: tempfile::TempDir,
    file: PathBuf,
    set: GeneratedBftSet,
}

impl BftSet {
    fn from(height: u64) -> Self {
        let set = generate_bft(4, devnet(), BudlRow::TestFast, height).expect("keys");
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("bft.json");
        set.keys.write_new(&file, None).expect("writes");
        Self { dir, file, set }
    }

    fn entries(&self) -> Vec<ValidatorEntry> {
        self.set
            .record
            .bft_validators
            .iter()
            .map(|record| record.entry().expect("hex"))
            .collect()
    }

    fn build(&self, domain: &ConsensusDomain) -> Result<VerifiedDomainCommitment, String> {
        let spec = block(domain, 0xC0);
        let message =
            domain_checkpoint_lane_message(devnet(), 0, spec.height, &hex::encode(spec.block_hash));
        let (mut members, _journal) = bft_members(
            &self.file,
            &self.entries(),
            &[0, 1, 2],
            spec.height,
            &message,
        )?;
        let shares = members
            .iter_mut()
            .map(|member| sign_bft_share(&spec, devnet(), 0, member))
            .collect::<Result<Vec<_>, _>>()?;
        combine_bft_commitment(&spec, devnet(), 0, 0, &self.entries(), &shares)
    }
}

/// A hub with a BFT domain of `set` whose tip is at `tip`.
fn bft_hub(set: &BftSet, tip: u64) -> AccountState {
    let mut state = AccountState::new();
    let mut row = default_domain(BFT, ConsensusKind::Bft, devnet(), "bft-quorum-commit", 1);
    row.validator_set_hash = bft_validator_set_hash(&set.entries()).expect("a set");
    register_domain(&mut state, row).expect("registers");
    let row = state.settlement.domains.get_mut(BFT).expect("a domain");
    row.last_committed_height = tip;
    row.last_committed_hash = if tip == 0 { [0; 32] } else { [0xBF; 32] };
    state
}

#[test]
fn a_bft_domain_out_of_one_time_keys_names_its_next_set() {
    // A test key has sixteen leaves: one of each height signs the blocks 0 to
    // 7, the other one set changes.
    let old = BftSet::from(0);
    let mut state = bft_hub(&old, 7);
    let refusal = old
        .build(&domain(&state, BFT))
        .expect_err("block 8 has no leaf");
    assert!(refusal.contains("the domain needs new keys"), "{refusal}");

    let plan_to = |state: &AccountState, next: &BftSet| {
        SetChangePlan::new(
            devnet(),
            hub_view(state, BFT),
            &old.set.record,
            &next.set.record,
        )
    };
    // Keys that start at block 0 would be spent already.
    let stale = BftSet::from(0);
    assert!(plan_to(&state, &stale)
        .expect_err("spent on arrival")
        .contains("has no leaf for block 8"));

    let next = BftSet::from(8);
    let plan = plan_to(&state, &next).expect("a plan the hub takes");
    let share = plan.sign(&old.file).expect("the kept leaves sign");
    // Signing the same plan again repeats the signatures, slot for slot.
    assert_eq!(plan.sign(&old.file).expect("signs again"), share);
    let signed = plan.complete(vec![share]).expect("a quorum");
    change(&mut state, devnet(), signed).expect("the hub takes it");
    let built = next.build(&domain(&state, BFT)).expect("signs block 8");
    send(
        &mut state,
        devnet(),
        SettlementTx::SubmitCommitment(Box::new(built)),
    )
    .expect("the domain goes on");
    assert_eq!(domain(&state, BFT).last_committed_height, 8);
    drop((old.dir, next.dir, stale.dir));
}

#[test]
fn a_proposal_nobody_finished_costs_a_signer_one_slot() {
    let old = BftSet::from(0);
    let state = bft_hub(&old, 3);
    let slots = |share: SetApproval| match share {
        SetApproval::Validators(signatures) => {
            signatures.iter().map(|s| s.slot).collect::<Vec<_>>()
        }
        SetApproval::Authorities(_) => Vec::new(),
    };
    // One change leaf for each of eight heights; the ninth proposal finds none.
    for expected in 0..9u32 {
        let next = BftSet::from(4);
        let plan = SetChangePlan::new(
            devnet(),
            hub_view(&state, BFT),
            &old.set.record,
            &next.set.record,
        )
        .expect("a plan");
        let signed = plan.sign(&old.file);
        if expected < 8 {
            assert_eq!(slots(signed.expect("a free leaf")), vec![expected; 4]);
        } else {
            assert!(signed
                .expect_err("none left")
                .contains("has no leaf for another"));
        }
    }
    // Blocks are still signed.
    assert!(old.build(&domain(&state, BFT)).is_ok());
}

#[test]
fn a_next_bft_set_proves_its_keys_and_never_moves_a_spent_tree() {
    let old = BftSet::from(0);
    let state = bft_hub(&old, 3);
    let row = domain(&state, BFT);
    let fresh = BftSet::from(4).entries();
    // A plan without signatures fails on its missing quorum once its next set
    // passes every rule.
    let check = |entries: Vec<ValidatorEntry>, production: bool| {
        let refusal = SetChangePlan {
            hub_chain_id: if production { testnet() } else { devnet() },
            domain: row.clone(),
            index: 0,
            current: SignerSet::Validators(old.entries()),
            next: SignerSet::Validators(entries),
            disabled_schemes: Vec::new(),
            admitted: None,
        }
        .complete(Vec::new())
        .expect_err("nobody signed");
        if refusal.contains("signed the change") {
            Ok(())
        } else {
            Err(refusal)
        }
    };
    check(fresh.clone(), false).expect("fresh keys");
    // Three members stay with the keys they have.
    let mut mixed = old.entries();
    mixed[3] = fresh[3].clone();
    check(mixed.clone(), false).expect("one member replaced");

    let refused = |entries, production, why: &str| {
        let refusal = check(entries, production).expect_err(why);
        assert!(refusal.contains(why), "expected '{why}', got '{refusal}'");
    };
    refused(fresh.clone(), true, "production row");
    refused(fresh[..3].to_vec(), false, "names 3 validators");
    let mut idle = fresh.clone();
    idle[0].stake = 0;
    refused(idle, false, "has no stake");
    let mut unproven = fresh.clone();
    unproven[0].pop_signature = fresh[1].pop_signature.clone();
    refused(unproven, false, "proof of possession");
    let mut shared = fresh.clone();
    shared[0].lane_key = fresh[1].lane_key.clone();
    refused(shared, false, "appears twice");
    // The tree of a member that stays, claimed for another era: its leaves
    // would sign new blocks with keys that signed old ones.
    let LaneKey::Budl {
        row: params,
        param,
        root,
        window,
        era_start,
    } = LaneKey::from_bytes(&mixed[0].lane_key).expect("a lane key")
    else {
        panic!("a lane A key");
    };
    mixed[0].lane_key = LaneKey::Budl {
        row: params,
        param,
        root,
        window,
        era_start: era_start + 3,
    }
    .to_bytes();
    refused(mixed, false, "in another form");
    refused(Vec::new(), false, "is empty");
}

#[test]
fn a_domain_without_a_signing_set_has_none_to_change() {
    let old = BftSet::from(0);
    let mut state = bft_hub(&old, 0);
    let next = BftSet::from(0);
    let plan = SetChangePlan::new(
        devnet(),
        hub_view(&state, BFT),
        &old.set.record,
        &next.set.record,
    )
    .expect("a plan");
    let share = plan.sign(&old.file).expect("signs");
    let signed = plan.complete(vec![share]).expect("a quorum");
    let row = state.settlement.domains.get_mut(BFT).expect("a domain");
    let kind = std::mem::replace(&mut row.kind, ConsensusKind::PoW);
    assert!(change(&mut state, devnet(), signed.clone())
        .expect_err("work has no signers")
        .contains("does not finalize under"));
    let row = state.settlement.domains.get_mut(BFT).expect("a domain");
    row.kind = kind;
    row.validator_set_hash = [0; 32];
    assert!(change(&mut state, devnet(), signed)
        .expect_err("no registered set")
        .contains("registered no signer set"));
}

#[test]
fn a_set_change_is_signed_whole_and_crosses_the_wire() {
    use crate::network::proto_conversions::pb;
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    admit(&mut state, &new);
    let plan = poa_plan(&state, &old, &new);
    let signed = plan
        .clone()
        .complete(old.sign_change(&plan))
        .expect("signed");
    let tx = |change: DomainSetChange| {
        Transaction::new_with_chain_id(
            Address::from([1; 32]),
            Address::zero(),
            0,
            1_000,
            0,
            Vec::new(),
            testnet(),
            TransactionType::Settlement(SettlementTx::ChangeSignerSet(Box::new(change))),
        )
    };
    let whole = tx(signed.clone());
    // Whatever a relaying node rewrites, the carrier's signature falls.
    let rewrites: [fn(&mut DomainSetChange); 5] = [
        |c| c.domain_id += 1,
        |c| c.index += 1,
        |c| std::mem::swap(&mut c.current, &mut c.next),
        |c| c.next = c.current.clone(),
        |c| {
            if let SetApproval::Authorities(signatures) = &mut c.approval {
                signatures[0].signature[0] ^= 1;
            }
        },
    ];
    for rewrite in rewrites {
        let mut other = signed.clone();
        rewrite(&mut other);
        assert_ne!(whole.signing_hash(), tx(other).signing_hash());
    }
    let wire = pb::ProtoTransaction::from(&whole);
    let size = prost::Message::encoded_len(&wire);
    assert!(
        size <= crate::consensus::budget::MAX_TX_BYTES,
        "{size} bytes do not fit a transaction"
    );
    let read = Transaction::try_from(wire).expect("decodes");
    assert_eq!(read.signing_hash(), whole.signing_hash());
}

/// The largest sets the door takes fit one transaction with a full approval,
/// so a domain that could be registered can always change its set.
#[test]
fn the_largest_sets_fit_one_transaction() {
    use crate::domain::finality_adapter::PoAAuthoritySignature;
    use crate::domain::quorum_keys::{AUTHORITY_SET_SIZES, VALIDATOR_SET_SIZES};
    use crate::settlement::set_rotation::SetChangeSignature;
    use budlum_budl::{BudlSignature, ParamsL5W8};
    let budget = crate::consensus::budget::MAX_TX_BYTES as u64;
    let (keys, record) = generate_poa(1, testnet()).expect("keys");
    let key = poa_authority_keys(&record.poa_authority_keys).expect("a key")[0].clone();
    let pair = &keys.authority_keypairs().expect("a pair")[0];
    let signature = PoAAuthoritySignature {
        authority: key.authority,
        signature: crate::consensus::authority_signature::sign_poa(
            &SchemeStatusRegistry::genesis(),
            pair,
            &[0; 32],
            &[0; 32],
        )
        .expect("signs"),
    };
    let most = *AUTHORITY_SET_SIZES.end();
    let poa = DomainSetChange {
        domain_id: POA,
        index: 0,
        current: SignerSet::Authorities(vec![key.clone(); most]),
        next: SignerSet::Authorities(vec![key; most]),
        approval: SetApproval::Authorities(vec![signature; most]),
    };
    let size = bincode::serialized_size(&poa).expect("sizes");
    assert!(size < budget, "{most} authorities take {size} bytes");

    let entry = BftSet::from(0).entries()[0].clone();
    let most = *VALIDATOR_SET_SIZES.end();
    let bft = DomainSetChange {
        domain_id: BFT,
        index: 0,
        current: SignerSet::Validators(vec![entry.clone(); most]),
        next: SignerSet::Validators(vec![entry; most]),
        approval: SetApproval::Validators(vec![
            SetChangeSignature {
                member: Address::zero(),
                slot: 0,
                // A signature of the row every public network signs with.
                signature: vec![0; BudlSignature::<ParamsL5W8>::encoded_len()],
            };
            most
        ]),
    };
    let size = bincode::serialized_size(&bft).expect("sizes");
    assert!(size < budget, "{most} validators take {size} bytes");
}

/// The signatures of `counted` authorities over the domain's next block.
fn signed_by(
    set: &PoaSet,
    domain: &ConsensusDomain,
    keys: &[PoAAuthorityKey],
    counted: &[Address],
) -> VerifiedDomainCommitment {
    let schemes = SchemeStatusRegistry::genesis();
    let spec = block(domain, 7);
    let mut signatures = Vec::new();
    for file in &set.files {
        let pairs: Vec<_> = QuorumKeys::load(file)
            .expect("loads")
            .authority_keypairs()
            .expect("seeds")
            .into_iter()
            .filter(|pair| counted.contains(&Address::from(pair.public_key().ed)))
            .collect();
        if !pairs.is_empty() {
            signatures.extend(sign_poa_shares(&schemes, &spec, keys, &pairs).expect("signs"));
        }
    }
    combine_poa_commitment(&schemes, &spec, keys, &signatures).expect("combines")
}

/// The registration of a domain shows the hub a hash, so a domain of one key
/// registers like any other. Its key finalized alone, as two thirds of the
/// authorities.
#[test]
fn one_key_finalizes_no_domain_on_a_public_network() {
    let set = PoaSet::new();
    for (names, chain_id, stands) in [
        (1, testnet(), false),
        (2, testnet(), false),
        (3, testnet(), true),
        (1, Network::Mainnet.chain_id().value(), false),
        (1, devnet(), true),
    ] {
        let keys = &set.authorities()[..names];
        let mut own = default_domain(41, ConsensusKind::PoA, 9_041, "poa-authority-quorum", 1);
        own.validator_set_hash =
            crate::domain::finality_adapter::poa_pq_authority_set_hash(&own, keys).expect("a hash");
        let mut state = AccountState::new();
        register_domain(&mut state, own).expect("registers");
        let signers: Vec<Address> = keys.iter().map(|key| key.authority).collect();
        let built = signed_by(&set, &domain(&state, 41), keys, &signers);
        let answer = send(
            &mut state,
            chain_id,
            SettlementTx::SubmitCommitment(Box::new(built)),
        );
        let height = domain(&state, 41).last_committed_height;
        if stands {
            answer.unwrap_or_else(|e| panic!("{names} on {chain_id}: {e}"));
            assert_eq!(height, 1);
        } else {
            let refusal = answer.expect_err("no quorum");
            assert!(refusal.contains("domain 41 has no quorum"), "{refusal}");
            assert_eq!(height, 0);
        }
    }
}

/// A permissioned domain whose memberships lapse rests on whoever is left.
/// Two still agree with each other; the last one waits for the admin, and
/// cannot name a set of its own either.
#[test]
fn the_last_admitted_authority_is_no_quorum() {
    let (old, new) = (PoaSet::new(), PoaSet::new());
    let mut state = poa_hub(&old);
    admit(&mut state, &new);
    let keys = old.authorities();
    let everyone: Vec<Address> = keys.iter().map(|key| key.authority).collect();
    let admin = Address::from([0xAD; 32]);
    let revoke = |state: &mut AccountState, member: Address| {
        state
            .poa_onboarding
            .revoke(POA, admin, member, 1, "left")
            .expect("revokes");
    };
    revoke(&mut state, everyone[0]);
    revoke(&mut state, everyone[1]);
    let two = signed_by(&old, &domain(&state, POA), &keys, &everyone[2..]);
    send(
        &mut state,
        testnet(),
        SettlementTx::SubmitCommitment(Box::new(two)),
    )
    .expect("two of two agree");

    revoke(&mut state, everyone[2]);
    let last = signed_by(&old, &domain(&state, POA), &keys, &everyone[3..]);
    let refusal = send(
        &mut state,
        testnet(),
        SettlementTx::SubmitCommitment(Box::new(last)),
    )
    .expect_err("one alone");
    assert!(refusal.contains("one alone is no quorum"), "{refusal}");
    assert_eq!(domain(&state, POA).last_committed_height, 1);

    let plan = poa_plan(&state, &old, &new);
    // The other machine holds no key that counts.
    let shares = old
        .files
        .iter()
        .filter_map(|file| plan.sign(file).ok())
        .collect();
    let signed = plan.complete(shares).expect("its own signature counts");
    assert_eq!(signed.approval.len(), 1);
    let refusal = change(&mut state, testnet(), signed).expect_err("one alone");
    assert!(refusal.contains("one alone is no quorum"), "{refusal}");
}

/// Votes of a validator set weigh their stake, so one of many validators can
/// be the whole quorum.
#[test]
fn a_validator_with_the_whole_quorum_is_none() {
    use crate::domain::finality_adapter::lone_validator;
    let set = |stakes: &[u64]| {
        let entries = (1u8..)
            .zip(stakes)
            .map(|(address, stake)| ValidatorEntry {
                address: Address::from([address; 32]),
                stake: *stake,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: Vec::new(),
            })
            .collect();
        crate::chain::finality::ValidatorSetSnapshot::new(0, entries)
    };
    assert_eq!(lone_validator(&set(&[1, 1, 1, 1])), None);
    assert_eq!(lone_validator(&set(&[199, 34, 33, 34])), None);
    assert!(lone_validator(&set(&[1, 1, 1])).is_some_and(|why| why.contains("names 3 validators")));
    let whole = lone_validator(&set(&[201, 33, 33, 33])).expect("67 per cent");
    assert!(whole.contains("alone"), "{whole}");
}
