//! The aggregation layer on a chain: a block that carries a claim frame is
//! built, sent, checked and executed, and every block rule refuses what it
//! must. The transactions sign inline under their account policy and refer
//! to the claims of polynomial openings; the claimed form of a program
//! account is checked on its own.

use std::sync::Arc;

use super::support::{claim_open, open_program_hash, reference_digest, reference_envelope};
use crate::aggregation::agg_key::AggregatorKey;
use crate::aggregation::backend::{AggBackend, TickCtx};
use crate::aggregation::chain::{
    account_claim_for, check_block, claim_domain, claim_program_auth, genesis_commitment,
    settlement_of, validate_params, ChainBackend,
};
use crate::aggregation::fees::{claim_fee, ClaimSettlement, FeePayout};
use crate::aggregation::frame::ClaimFrame;
use crate::aggregation::object::derive_claim;
use crate::aggregation::params::{AggMode, AggParams};
use crate::aggregation::pool::PoolItem;
use crate::chain::blockchain::Blockchain;
use crate::chain::genesis::GenesisConfig;
use crate::consensus::PoWEngine;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::block::Block;
use crate::core::transaction::Transaction;
use crate::crypto::auth_policy::DeviceRow;
use crate::crypto::key_derivation::{PolicyAccount, RootSecret};
use crate::crypto::scheme::SchemeStatusRegistry;
use crate::domain::types::Hash32;
use crate::execution::executor::Executor;

pub(super) const CHAIN: u64 = 45262;
pub(super) const FEE: u64 = 100_000;
pub(super) const AMOUNT: u64 = 10;
/// Fee of one claim of an opening under `params`.
pub(super) fn reference_fee(params: &AggParams) -> u64 {
    let domain = claim_domain(CHAIN).expect("domain");
    let claim = super::support::reference(0).1.clone();
    assert_eq!(reference_digest(0, domain), claim.digest(domain));
    claim_fee(params, &claim)
}

pub(super) fn aggregator_seed() -> zeroize::Zeroizing<[u8; 32]> {
    zeroize::Zeroizing::new([0xA6; 32])
}

pub(super) fn aggregator_key() -> AggregatorKey {
    AggregatorKey::new(&aggregator_seed(), budlum_budl::lms::LmsHeight::H5)
}

pub(super) fn aggregator() -> Address {
    aggregator_key().address()
}

pub(super) fn producer() -> Address {
    Address::from([0xB7; 32])
}

pub(super) fn recipient() -> Address {
    Address::from([0x44; 32])
}

pub(super) fn on() -> AggParams {
    AggParams {
        mode: AggMode::On,
        ..AggParams::default()
    }
}

/// An open program account: its transactions are authorized by the proof
/// of the open program.
pub(super) fn sender(seed: u8) -> Address {
    Address::from([seed; 32])
}

/// An account that signs under its policy, with the leaf it signs with
/// next.
pub(super) struct Wallet {
    account: PolicyAccount,
    next_leaf: u32,
}

impl Wallet {
    pub(super) fn address(&self) -> Address {
        Address::from(self.account.address)
    }

    /// Sign `tx` with the next leaf of the device.
    pub(super) fn sign(&mut self, tx: &mut Transaction) {
        let mut rnd = [0u8; 32];
        rnd[..4].copy_from_slice(&self.next_leaf.to_be_bytes());
        tx.sign_v10(
            &mut self.account.signer,
            self.next_leaf,
            tx.nonce == 0,
            &rnd,
        )
        .expect("policy signature");
        self.next_leaf += 1;
    }
}

/// The policy account of `seed`, with a test device: the chain under test
/// is no public network.
pub(super) fn wallet(seed: u8) -> Wallet {
    let account = RootSecret::derive(&[seed; 32], "")
        .expect("root")
        .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
        .expect("policy account");
    Wallet {
        account,
        next_leaf: 0,
    }
}

/// A transfer of `wallet` with nonce `nonce` that refers to `refs`, signed.
pub(super) fn signed(wallet: &mut Wallet, nonce: u64, fee: u64, refs: Vec<Hash32>) -> Transaction {
    let mut tx = Transaction::new_with_fee(
        wallet.address(),
        recipient(),
        AMOUNT,
        fee,
        nonce,
        Vec::new(),
    );
    tx.chain_id = CHAIN;
    tx.claim_refs = refs;
    wallet.sign(&mut tx);
    tx
}

/// A transfer of `wallet` that refers to the claim of the opening numbered
/// `n`, signed, with the envelope of that opening.
pub(super) fn with_reference(
    wallet: &mut Wallet,
    nonce: u64,
    fee: u64,
    n: u16,
) -> (Transaction, crate::aggregation::envelope::Envelope) {
    let domain = claim_domain(CHAIN).expect("domain");
    let tx = signed(wallet, nonce, fee, vec![reference_digest(n, domain)]);
    let envelope = reference_envelope(n, domain, tx.signing_hash());
    (tx, envelope)
}

pub(super) fn genesis(params: Option<AggParams>, funded: &[Address]) -> GenesisConfig {
    let mut config = GenesisConfig::new(CHAIN);
    for address in funded {
        config = config.with_allocation(*address, 10_000_000);
    }
    config.aggregation = params;
    config
}

pub(super) fn chain(config: GenesisConfig) -> Blockchain {
    Blockchain::new_with_genesis(Arc::new(PoWEngine::new(0)), None, CHAIN, None, Some(config))
}

/// A chain whose accounts `open` are open program accounts.
pub(super) fn program_chain(config: GenesisConfig, open: &[Address]) -> Blockchain {
    let mut chain = chain(config);
    for account in open {
        chain
            .state
            .set_auth_program_hash(account, Some(open_program_hash()));
    }
    chain
}

/// A transfer of the open program account `from` with nonce `nonce`. It
/// carries no witness: the proof of the program authorizes it.
pub(super) fn transfer(from: Address, nonce: u64, fee: u64) -> Transaction {
    let mut tx = Transaction::new_with_fee(from, recipient(), AMOUNT, fee, nonce, Vec::new());
    tx.chain_id = CHAIN;
    tx.hash = tx.calculate_hash();
    tx
}

/// One tick frame over the objects `envelopes`.
fn tick(params: &AggParams, envelopes: &[crate::aggregation::envelope::Envelope]) -> ClaimFrame {
    let registry = SchemeStatusRegistry::genesis();
    let domain = claim_domain(CHAIN).expect("domain");
    let items: Vec<PoolItem> = envelopes
        .iter()
        .map(|envelope| PoolItem {
            envelope: envelope.clone(),
            claim: derive_claim(&registry, envelope).expect("the object verifies"),
        })
        .collect();
    let ctx = TickCtx::new(domain, aggregator_key());
    ChainBackend::new(params, &registry)
        .prove_tick(&ctx, &items)
        .expect("tick")
}

/// Two chains with the layer on and one block that carries a frame over the
/// claim one transfer refers to: produced by the first, not yet seen by the
/// second.
fn frame_block() -> (Blockchain, Blockchain, Block, Transaction) {
    let mut sender = wallet(1);
    let config = || genesis(Some(on()), &[sender.address()]);
    let mut left = chain(config());
    let right = chain(config());
    let (tx, envelope) = with_reference(&mut sender, 0, FEE, 0);
    let frame = tick(&on(), std::slice::from_ref(&envelope));
    left.set_block_frame(frame, vec![tx.clone()])
        .expect("frame taken");
    let block = left.produce_block(producer()).expect("block");
    (left, right, block, tx)
}

/// Seal a block again after a change to its body or header.
fn reseal(block: &mut Block) {
    block.witness_root = Some(block.calculate_witness_root());
    block.tx_root = block.calculate_tx_root();
    // A block that committed its content commits the new content too, so
    // the refusal under test is the rule the test names.
    if block.proposal_commit != [0u8; 32] {
        block.proposal_commit = block.proposal_commitment();
    }
    block.hash = block.calculate_hash();
}

#[test]
fn a_claimed_transaction_keeps_its_id_and_carries_its_claim() {
    let tx = transfer(sender(1), 0, FEE);
    let (claimed, envelope) = claim_open(&tx);

    assert_eq!(claimed.hash, tx.hash);
    assert_eq!(claimed.signing_hash(), tx.signing_hash());
    assert!(claimed.signature.is_none());
    assert!(claimed.signer_public_key.is_empty());
    assert!(claimed.claimed_shape_is_canonical());
    // The object is the proof of the program over this transaction.
    assert_eq!(envelope.tx_hash, tx.signing_hash());
    let domain = claim_domain(CHAIN).expect("domain");
    let claim = derive_claim(&SchemeStatusRegistry::genesis(), &envelope).expect("verifies");
    assert_eq!(claimed.auth_claim, Some(claim.digest(domain)));
    assert_eq!(
        account_claim_for(&claimed, Some(open_program_hash())),
        Some(claim)
    );
    // An account with no program has no claim.
    assert_eq!(account_claim_for(&claimed, None), None);
    // Nothing verifies a claimed transaction on its own.
    assert!(!claimed.verify());
    // A claimed transaction cannot be claimed again.
    let object =
        crate::aggregation::programs::prog_claim::StarkProofObject::decode(&envelope.payload)
            .expect("the object decodes");
    assert!(claim_program_auth(&claimed, open_program_hash(), &object).is_none());
}

#[test]
fn claim_references_are_inside_the_signing_hash() {
    use crate::crypto::auth_policy::DeviceRow;
    use crate::crypto::key_derivation::RootSecret;
    let mut account = RootSecret::derive(&[7u8; 32], "")
        .expect("root")
        .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
        .expect("policy account");
    let mut plain = transfer(Address::from(account.address), 0, FEE);
    plain
        .sign_v10(&mut account.signer, 0, true, &[1; 32])
        .expect("policy signature");
    let registry = SchemeStatusRegistry::genesis();
    assert!(plain.verify_in(&registry));
    let mut with_refs = plain.clone();
    with_refs.claim_refs = vec![[1; 32], [2; 32]];
    let mut swapped = plain.clone();
    swapped.claim_refs = vec![[2; 32], [1; 32]];
    let mut one = plain.clone();
    one.claim_refs = vec![[1; 32]];

    let hashes = [
        plain.signing_hash(),
        with_refs.signing_hash(),
        swapped.signing_hash(),
        one.signing_hash(),
    ];
    for (i, a) in hashes.iter().enumerate() {
        for b in hashes.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
    // The signature of the plain transaction does not cover the references:
    // adding one after signing breaks it.
    with_refs.hash = with_refs.calculate_hash();
    assert!(!with_refs.verify_in(&registry));
    with_refs
        .sign_v10(&mut account.signer, 1, true, &[2; 32])
        .expect("policy signature");
    assert!(with_refs.verify_in(&registry));
}

#[test]
fn the_witness_bytes_of_a_claimed_transaction_carry_its_claim() {
    let tx = transfer(sender(1), 0, FEE);
    let (claimed, _) = claim_open(&tx);
    let mut other = claimed.clone();
    other.auth_claim = Some([9; 32]);
    let mut none = claimed.clone();
    none.auth_claim = None;
    assert_ne!(claimed.witness_bytes(), other.witness_bytes());
    assert_ne!(claimed.witness_bytes(), none.witness_bytes());
    assert_eq!(
        claimed.witness_bytes().len(),
        none.witness_bytes().len() + 33
    );
}

#[test]
fn a_block_with_a_frame_is_built_and_accepted() {
    let (mut left, mut right, block, tx) = frame_block();

    let frame = block
        .claim_frame
        .as_ref()
        .expect("the block carries a frame");
    let domain = claim_domain(CHAIN).expect("domain");
    assert_eq!(block.frame_hash, Some(frame.hash(domain).expect("hash")));
    assert_eq!(frame.claims.len(), 1);
    let carried = block
        .transactions
        .iter()
        .find(|t| t.hash == tx.hash)
        .expect("the transaction is in the block");
    // It signs inline and refers to the claim of the frame.
    assert!(carried.signature.is_some());
    assert!(!carried.is_claimed());
    assert_eq!(carried.claim_refs, vec![frame.claims[0].digest(domain)]);

    right
        .validate_and_add_block(block.clone())
        .expect("the block is valid");
    assert_eq!(right.chain.len(), left.chain.len());
    assert_eq!(
        right.state.calculate_state_root(),
        left.state.calculate_state_root()
    );
    assert_eq!(right.state.get_balance(&recipient()), AMOUNT);
    assert_eq!(right.state.get_nonce(&tx.from), 1);
}

#[test]
fn claim_fees_leave_the_transaction_fee_and_reach_the_aggregator_and_the_producer() {
    let (left, _, _, tx) = frame_block();
    let state = &left.state;
    let fee = reference_fee(&on());
    // Half of the claim fee goes to the aggregator of the segment.
    assert_eq!(state.get_balance(&aggregator()), fee / 2);
    // The producer earns the other half and what is left of the fee after
    // the claim fee and the burn.
    let rest = FEE - fee;
    let burn = state.tokenomics.metabolic_burn(rest);
    assert_eq!(state.get_balance(&producer()), fee - fee / 2 + rest - burn);
    // The sender paid the amount and the fee, no more.
    assert_eq!(state.get_balance(&tx.from), 10_000_000 - AMOUNT - FEE);
}

#[test]
fn a_block_with_a_frame_survives_the_wire_and_the_store() {
    let (_, _, block, _) = frame_block();

    let proto = crate::network::proto_conversions::pb::ProtoBlock::from(&block);
    let back = Block::try_from(proto).expect("the wire form decodes");
    assert_eq!(back, block);

    let stored = bincode::serialize(&block).expect("serialize");
    let back: Block = bincode::deserialize(&stored).expect("deserialize");
    assert_eq!(back, block);

    let json = serde_json::to_string(&block).expect("json");
    let back: Block = serde_json::from_str(&json).expect("json decodes");
    assert_eq!(back, block);
}

#[test]
fn a_chain_that_reorganizes_onto_a_block_with_a_frame_checks_it_and_agrees() {
    let (mut left, mut right, _, tx) = frame_block();
    assert!(right.try_reorg(left.chain.clone()).expect("reorg"));
    assert_eq!(
        right.state.calculate_state_root(),
        left.state.calculate_state_root()
    );
    assert_eq!(right.state.get_nonce(&tx.from), 1);
    assert_eq!(
        right.state.get_balance(&aggregator()),
        reference_fee(&on()) / 2
    );
}

#[test]
fn a_candidate_chain_whose_frame_proof_is_wrong_is_refused() {
    let (left, mut right, _, _) = frame_block();
    let mut candidate = left.chain;
    let last = candidate.last_mut().expect("tip");
    let frame = last.claim_frame.as_mut().expect("frame");
    let at = frame.proof.len() - 1;
    frame.proof[at] ^= 0x01;
    let domain = claim_domain(CHAIN).expect("domain");
    last.frame_hash = Some(frame.hash(domain).expect("hash"));
    reseal(last);
    assert!(right.try_reorg(candidate).is_err());
    assert_eq!(right.chain.len(), 1);
}

#[test]
fn a_block_whose_frame_is_missing_or_swapped_is_refused() {
    // Frame hash without a frame.
    let (_, mut right, block, _) = frame_block();
    let mut bare = block.clone();
    bare.claim_frame = None;
    assert!(right
        .validate_and_add_block(bare)
        .unwrap_err()
        .contains("not both present"));

    // Frame without a frame hash.
    let mut unsealed = block.clone();
    unsealed.frame_hash = None;
    reseal(&mut unsealed);
    assert!(right
        .validate_and_add_block(unsealed)
        .unwrap_err()
        .contains("not both present"));

    // The frame of the body is not the frame of the header (rule 10).
    let mut swapped = block.clone();
    let frame = swapped.claim_frame.as_mut().expect("frame");
    let at = frame.proof.len() - 1;
    frame.proof[at] ^= 0x01;
    assert!(right
        .validate_and_add_block(swapped)
        .unwrap_err()
        .contains("frame hash"));

    // The untouched block is still accepted: nothing above changed the chain.
    right.validate_and_add_block(block).expect("valid");
}

#[test]
fn a_block_whose_frame_proof_does_not_verify_is_refused() {
    let (_, mut right, block, _) = frame_block();
    let mut forged = block;
    let frame = forged.claim_frame.as_mut().expect("frame");
    let at = frame.proof.len() - 1;
    frame.proof[at] ^= 0x01;
    let domain = claim_domain(CHAIN).expect("domain");
    forged.frame_hash = Some(frame.hash(domain).expect("hash"));
    reseal(&mut forged);
    // A block the engine refuses never costs the check of its proof.
    let mut stray = forged.clone();
    stray.previous_hash = "11".repeat(32);
    reseal(&mut stray);
    let refused = right.validate_and_add_block(stray).unwrap_err();
    assert!(refused.contains("Previous hash mismatch"), "{refused}");
    assert!(right
        .validate_and_add_block(forged)
        .unwrap_err()
        .contains("proof"));
    assert_eq!(right.chain.len(), 1);
}

#[test]
fn a_block_whose_transaction_claims_another_digest_is_refused() {
    let (_, mut right, block, tx) = frame_block();

    // Changing the claim without resealing changes the witness root.
    let mut loose = block;
    for t in &mut loose.transactions {
        if t.hash == tx.hash {
            t.auth_claim = Some([7; 32]);
        }
    }
    assert!(right
        .validate_and_add_block(loose.clone())
        .unwrap_err()
        .contains("witness_root"));

    // Resealed, it breaks rule 6.
    reseal(&mut loose);
    assert!(right
        .validate_and_add_block(loose)
        .unwrap_err()
        .contains("claims the wrong digest"));
}

#[test]
fn a_transaction_whose_claim_reference_was_changed_is_refused() {
    let (_, mut right, block, tx) = frame_block();
    let mut moved = block;
    for t in &mut moved.transactions {
        if t.hash == tx.hash {
            t.claim_refs = vec![[7; 32]];
        }
    }
    reseal(&mut moved);
    // The reference is outside the frame, the claim of the frame is used by
    // nobody, and the signature no longer covers the transaction.
    assert!(right.validate_and_add_block(moved).is_err());
    assert_eq!(right.chain.len(), 1);
}

#[test]
fn a_block_whose_claim_no_transaction_uses_is_refused() {
    let (_, mut right, block, tx) = frame_block();
    let mut orphaned = block;
    orphaned.transactions.retain(|t| t.hash != tx.hash);
    reseal(&mut orphaned);
    assert!(right
        .validate_and_add_block(orphaned)
        .unwrap_err()
        .contains("no transaction refers to claim"));
}

#[test]
fn a_block_whose_transaction_claims_without_a_frame_is_refused() {
    let (_, mut right, block, _) = frame_block();
    let mut bare = block;
    bare.claim_frame = None;
    bare.frame_hash = None;
    reseal(&mut bare);
    assert!(right
        .validate_and_add_block(bare)
        .unwrap_err()
        .contains("outside the frame"));
}

#[test]
fn a_resealed_block_with_stolen_segment_aggregator_is_refused() {
    let (_, mut right, block, _) = frame_block();
    let mut stolen = block;
    let frame = stolen.claim_frame.as_mut().expect("frame");
    frame.segments[0].aggregator = Address::from([0x99; 32]);
    let domain = claim_domain(CHAIN).expect("domain");
    stolen.frame_hash = Some(frame.hash(domain).expect("hash"));
    reseal(&mut stolen);
    let err = right
        .validate_and_add_block(stolen)
        .expect_err("stolen aggregator segment must fail attestation");
    assert!(
        err.contains("attestation"),
        "expected attestation refusal, got: {err}"
    );
}

#[test]
fn an_unclaimed_program_account_transaction_is_refused_while_the_layer_is_on() {
    let sender = sender(1);
    let mut node = program_chain(genesis(Some(on()), &[sender]), &[sender]);
    let tx = transfer(sender, 0, FEE);

    // The mempool does not take it: the account has no other authority.
    let error = node.add_transaction(tx.clone()).expect_err("refused");
    assert!(error.contains("Program account"), "{error}");

    // A block that carries it unclaimed breaks the block rule.
    let mut block = node.produce_block(producer()).expect("empty block");
    let mut peer = program_chain(genesis(Some(on()), &[sender]), &[sender]);
    block.transactions.push(tx);
    reseal(&mut block);
    let error = peer.validate_and_add_block(block).unwrap_err();
    assert!(error.contains("is not claimed"), "{error}");
}

#[test]
fn a_chain_with_the_layer_off_takes_no_claim_anywhere() {
    let mut sender = wallet(7);
    let config = || genesis(None, &[sender.address()]);
    let mut node = chain(config());
    let mut peer = chain(config());
    let (with_ref, envelope) = with_reference(&mut sender, 0, FEE, 0);
    let frame = tick(&on(), std::slice::from_ref(&envelope));
    let tx = signed(&mut sender, 0, FEE, Vec::new());
    // A claimed transaction: its claim stands for its witness.
    let mut claimed = transfer(sender.address(), 0, FEE);
    claimed.auth_claim = Some(with_ref.claim_refs[0]);
    claimed.signature_version = crate::core::transaction::SIGNATURE_VERSION_V5;
    claimed.hash = claimed.calculate_hash();
    assert!(claimed.claimed_shape_is_canonical());

    // The producer door is closed.
    assert!(node
        .set_block_frame(frame.clone(), vec![claimed.clone()])
        .is_err());
    assert!(node
        .set_block_frame(frame.clone(), vec![with_ref.clone()])
        .is_err());
    // The mempool takes neither a claimed transaction nor a claim reference.
    assert!(node.add_transaction(claimed.clone()).is_err());
    let error = node.add_transaction(with_ref).expect_err("refused");
    assert!(error.contains("aggregation is not on"), "{error}");
    // The inline transaction is what it always was.
    node.add_transaction(tx)
        .expect("an inline policy transaction");

    // A block that uses the layer is refused whatever it carries.
    let block = node.produce_block(producer()).expect("block");
    let domain = claim_domain(CHAIN).expect("domain");
    let mut framed = block.clone();
    framed.frame_hash = Some(frame.hash(domain).expect("hash"));
    framed.claim_frame = Some(frame);
    reseal(&mut framed);
    let error = peer.validate_and_add_block(framed).unwrap_err();
    assert!(error.contains("aggregation is not on"), "{error}");
    let mut claimed_block = block.clone();
    claimed_block.transactions.push(claimed);
    reseal(&mut claimed_block);
    let error = peer.validate_and_add_block(claimed_block).unwrap_err();
    assert!(error.contains("aggregation is not on"), "{error}");
    // The block as built is valid: the layer changes nothing while off.
    peer.validate_and_add_block(block).expect("valid");
}

#[test]
fn the_genesis_of_a_chain_with_the_layer_on_commits_to_its_parameters() {
    let off = genesis(None, &[]).build_genesis_block();
    let explicit_off = genesis(Some(AggParams::default()), &[]).build_genesis_block();
    let on_block = genesis(Some(on()), &[]).build_genesis_block();
    let dearer = genesis(
        Some(AggParams {
            claim_fee_per_byte: 65,
            ..on()
        }),
        &[],
    )
    .build_genesis_block();

    // Off changes no rule: the genesis is the one it always was.
    assert_eq!(off.frame_hash, None);
    assert_eq!(off.hash, explicit_off.hash);
    // On is another chain, and so is On with another consensus parameter.
    assert_eq!(on_block.frame_hash, genesis_commitment(&on(), CHAIN));
    assert!(on_block.frame_hash.is_some());
    assert_ne!(on_block.hash, off.hash);
    assert_ne!(on_block.hash, dearer.hash);
    // A node-local parameter is not consensus.
    let slower = genesis(
        Some(AggParams {
            tick_ms: 2000,
            ..on()
        }),
        &[],
    )
    .build_genesis_block();
    assert_eq!(on_block.hash, slower.hash);

    // A genesis block that claims another commitment is not this chain's.
    let registry = SchemeStatusRegistry::genesis();
    assert!(check_block(&on(), &registry, &on_block).is_ok());
    assert!(check_block(&on(), &registry, &off).is_err());
    assert!(check_block(&AggParams::default(), &registry, &on_block).is_err());
}

#[test]
fn parameters_a_chain_cannot_run_with_are_refused_at_startup() {
    assert!(validate_params(&AggParams::default(), CHAIN).is_ok());
    assert!(validate_params(&on(), CHAIN).is_ok());
    // Mainnet and public Testnet reject mode `on` until recursive leaf proving lands.
    assert!(validate_params(&on(), 45260).is_err());
    assert!(validate_params(&on(), 45261).is_err());
    assert!(validate_params(&AggParams::default(), 45260).is_ok());
    assert!(validate_params(&AggParams::default(), 45261).is_ok());
    // A share over the whole.
    assert!(validate_params(
        &AggParams {
            agg_share_bps: 10_001,
            ..AggParams::default()
        },
        CHAIN
    )
    .is_err());
    // A limit the wire cannot carry.
    assert!(validate_params(
        &AggParams {
            max_claims_per_block: 65_537,
            ..AggParams::default()
        },
        CHAIN
    )
    .is_err());
    // A chain id that is no claim domain.
    assert!(validate_params(&on(), u64::from(u32::MAX) + 1).is_err());
}

#[test]
fn a_transaction_that_cannot_pay_for_its_claim_fails_and_the_producer_drops_its_frame() {
    let mut sender = wallet(1);
    let dear = AggParams {
        claim_fee_per_byte: 10_000,
        ..on()
    };
    let mut node = chain(genesis(Some(dear), &[sender.address()]));
    let (claimed, envelope) = with_reference(&mut sender, 0, FEE, 0);
    let frame = tick(&dear, std::slice::from_ref(&envelope));

    // The settlement of a block that carried it: the transaction fails and
    // nobody is paid; the claim stays in the frame.
    let mut probe = Block::new_with_chain_id(1, "0".repeat(64), vec![claimed.clone()], CHAIN);
    probe.claim_frame = Some(frame.clone());
    let fees = settlement_of(&dear, &probe).expect("settles");
    assert_eq!(fees.failed, vec![true]);
    assert_eq!(fees.charged, vec![0]);
    assert_eq!(fees.payout.aggregators, vec![(aggregator(), 0)]);
    assert_eq!(fees.payout.producer, 0);

    // The producer does not put such a frame into a block.
    node.set_block_frame(frame, vec![claimed]).expect("taken");
    let block = node.produce_block(producer()).expect("block");
    assert!(block.claim_frame.is_none());
    assert!(block.frame_hash.is_none());
    assert!(block.transactions.iter().all(|t| !t.uses_claims()));
    assert_eq!(node.state.get_nonce(&sender.address()), 0);
}

/// The numbers of the external chains (1 to 7) and the Garden range are no
/// operator's to take. Every road a transaction comes in by refuses them: the
/// pool, the precheck, the object pool of the aggregator, the frame of a
/// block and the block a producer builds.
#[test]
fn a_reserved_domain_number_is_refused_on_every_road_into_a_block() {
    // Each registration is the first of its account: the chains differ, and
    // the test device has room for a few signatures only.
    let registration = |id: u32, refs: Vec<Hash32>| {
        let mut sender = wallet(1);
        let mut domain = crate::domain::default_domain(
            id,
            crate::domain::ConsensusKind::PoW,
            CHAIN + 100,
            "pow-header-chain-v1",
            0,
        );
        domain.operator = Some(sender.address());
        let mut tx = Transaction::new_with_chain_id(
            sender.address(),
            Address::zero(),
            0,
            FEE,
            0,
            Vec::new(),
            CHAIN,
            crate::core::transaction::TransactionType::Settlement(
                crate::settlement::domains::SettlementTx::RegisterDomain(Box::new(domain)),
            ),
        );
        tx.claim_refs = refs;
        sender.sign(&mut tx);
        (tx, id)
    };
    let domain = claim_domain(CHAIN).expect("domain");
    let garden = crate::chain::blockchain::garden_domain_id(CHAIN);
    let ids = (1..=7).chain([1 << 31, garden, u32::MAX]);
    let plain: Vec<_> = ids.clone().map(|id| registration(id, Vec::new())).collect();
    let claiming: Vec<_> = ids
        .map(|id| registration(id, vec![reference_digest(0, domain)]))
        .collect();
    let (free, _) = registration(101, Vec::new());
    let (free_claiming, _) = registration(101, vec![reference_digest(0, domain)]);
    let node = || {
        // Enough for the bond: nothing but the number stands in the way.
        let config = genesis(Some(on()), &[]).with_allocation(free.from, 1_000_000_000);
        let mut node = chain(config);
        assert!(node.enable_aggregator(aggregator_key()).is_some());
        node
    };

    for (tx, id) in plain {
        let mut node = node();
        let answer = node.tx_precheck(&tx);
        assert_eq!(answer["accepted"], false, "{id}: {answer}");
        assert!(
            answer["reasons"].to_string().contains("reserved"),
            "{id}: {answer}"
        );
        let pooled = node.add_transaction(tx);
        let block = node.produce_block(producer()).expect("block");
        assert!(block.transactions.is_empty(), "{id}: {pooled:?}");
        assert!(node.state.settlement.domains.get(id).is_none(), "{id}");
        assert_eq!(node.state.get_nonce(&free.from), 0, "{id}");
    }
    for (tx, id) in claiming {
        let envelope = reference_envelope(0, domain, tx.signing_hash());
        // A frame handed to the producer directly.
        let mut node = node();
        let frame = tick(&on(), std::slice::from_ref(&envelope));
        node.set_block_frame(frame, vec![tx.clone()])
            .expect("taken");
        let block = node.produce_block(producer()).expect("block");
        assert!(block.claim_frame.is_none(), "{id}");
        assert!(block.transactions.is_empty(), "{id}");
        // The object pool, and what the aggregator makes of it.
        let taken = node.receive_object(&envelope.encode(), tx);
        node.aggregation_tick();
        let block = node.produce_block(producer()).expect("block");
        assert!(block.transactions.is_empty(), "{id}: {taken:?}");
        assert!(node.state.settlement.domains.get(id).is_none(), "{id}");
    }

    // The same transaction with a free number passes both ways.
    let mut open = node();
    let answer = open.tx_precheck(&free);
    assert_eq!(answer["accepted"], true, "{answer}");
    open.add_transaction(free.clone()).expect("pool");
    open.produce_block(producer()).expect("block");
    assert!(open.state.settlement.domains.get(101).is_some());
    let mut open = node();
    let envelope = reference_envelope(0, domain, free_claiming.signing_hash());
    assert_eq!(
        open.receive_object(&envelope.encode(), free_claiming),
        Ok(true)
    );
    open.aggregation_tick();
    open.produce_block(producer()).expect("block");
    assert!(open.state.settlement.domains.get(101).is_some());
}

#[test]
fn a_failed_transaction_is_not_executed_and_pays_nothing() {
    let mut sender = wallet(1);
    let mut state: AccountState = genesis(Some(on()), &[sender.address()]).build_state();
    let (claimed, _) = with_reference(&mut sender, 0, FEE, 0);
    let before = state.calculate_state_root();
    let failed = ClaimSettlement {
        charged: vec![0],
        failed: vec![true],
        payout: FeePayout {
            aggregators: vec![(aggregator(), 0)],
            producer: 0,
        },
    };
    Executor::apply_block_candidate_with_claims(
        &mut state,
        std::slice::from_ref(&claimed),
        Some(&producer()),
        &failed,
        |_, _| Err("a failed transaction is not even checked".into()),
        false,
    )
    .expect("the block applies");
    assert_eq!(state.calculate_state_root(), before);
    assert_eq!(state.get_nonce(&sender.address()), 0);
    assert_eq!(state.get_balance(&producer()), 0);
}

#[test]
fn a_claim_fee_above_the_fee_of_its_payer_stops_the_block() {
    let mut sender = wallet(1);
    let mut state: AccountState = genesis(Some(on()), &[sender.address()]).build_state();
    let (claimed, _) = with_reference(&mut sender, 0, FEE, 0);
    // A settlement no valid block has: it charges more than the fee.
    let overcharged = ClaimSettlement {
        charged: vec![FEE + 1],
        failed: vec![false],
        payout: FeePayout::default(),
    };
    assert!(Executor::apply_block_candidate_with_claims(
        &mut state,
        std::slice::from_ref(&claimed),
        Some(&producer()),
        &overcharged,
        |_, _| Ok(()),
        false,
    )
    .is_err());
}
