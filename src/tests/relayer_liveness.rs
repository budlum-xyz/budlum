//! Tests for this turn's features:
//! 1. `CrossDomainMessage` -> relayer registration gating
//! 2. Liveness: absence suspends and never cuts the stake
//! 3. A relayed message is registered by a transaction
//!
//! Unit-level behaviour of the liveness tracker itself lives in
//! `registry::liveness::tests`; here we exercise the wiring through
//! `Blockchain` / `AccountState`.

use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::account::AccountState;
use crate::core::address::Address;

use crate::core::chain_config::FIXED_POINT_SCALE;
use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
use crate::cross_domain::MessageKind;
use crate::registry::role::roles;
use std::collections::HashSet;
use std::sync::Arc;

fn addr(b: u8) -> Address {
    Address::from([b; 32])
}

fn fresh_chain() -> Blockchain {
    let consensus = Arc::new(PoWEngine::new(0));
    let mut bc = Blockchain::new(consensus, None, 45262, None);
    for (id, chain) in [(1, 1338), (2, 1339)] {
        let kind = crate::domain::types::ConsensusKind::PoS;
        let row = crate::domain::default_domain(id, kind, chain, "pos", 0);
        bc.state.settlement.domains.register(row).unwrap();
    }
    bc
}

/// Set the deprecated flag to prove it cannot re-enable absence slashing.
fn set_legacy_liveness_flag(bc: &mut Blockchain) {
    let mut params = *bc.state.registry.params();
    params.liveness_slashing_enabled = true;
    bc.state.registry.set_params(params);
}

fn relayed_message(sender: Address, nonce: u64) -> CrossDomainMessage {
    CrossDomainMessage::new(CrossDomainMessageParams {
        source_domain: 1,
        target_domain: 2,
        source_height: 10,
        event_index: 0,
        nonce,
        sender,
        recipient: addr(0xEE),
        payload_hash: [9u8; 32],
        kind: MessageKind::Custom(b"relayed".to_vec()),
        expiry_height: 100,
    })
    .with_source_quantum_class(Some(crate::crypto::facts::QuantumClass::Classical))
}

/// The message `keypair` relays: the sender is the keypair's own address, so
/// the relayer gate names the account that signs the transaction around it.
fn signed_relayed_message(
    keypair: &crate::crypto::primitives::KeyPair,
    nonce: u64,
) -> CrossDomainMessage {
    let mut message = relayed_message(Address::from(keypair.public_key_bytes()), nonce);
    // The door verifies the sender envelope, so the fixture signs what the
    // sender side signs: an empty envelope is a refusal, not a pass.
    message.sign_sender_ed25519(keypair);
    message
}

/// A V4 transaction from `keypair` that carries `message` through the
/// `RelayCrossDomainMessage` door.
fn relay_tx(
    keypair: &crate::crypto::primitives::KeyPair,
    message: CrossDomainMessage,
) -> crate::core::transaction::Transaction {
    let from = Address::from(keypair.public_key_bytes());
    let mut tx = crate::core::transaction::Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        0,
        Vec::new(),
        45262,
        crate::core::transaction::TransactionType::RelayCrossDomainMessage(message),
    );
    tx.sign(keypair);
    tx
}

/// A bonded relayer with a fresh Ed25519 key, funded for fees.
fn bonded_relayer(bc: &mut Blockchain) -> (crate::crypto::primitives::KeyPair, Address) {
    let keypair = crate::crypto::primitives::KeyPair::generate().unwrap();
    let relayer = Address::from(keypair.public_key_bytes());
    bc.state.add_balance(&relayer, 5_000);
    bc.state.bond_relayer(&relayer, 2_000).unwrap();
    assert!(bc.state.registry.is_active_relayer(&relayer));
    (keypair, relayer)
}

// --- 1. Relayer gating -------------

#[test]
fn unregistered_account_cannot_submit_cross_domain_message() {
    let mut bc = fresh_chain();
    let stranger = addr(0x01);
    let err = bc
        .state
        .register_relayed_cross_domain_message(&stranger, &relayed_message(stranger, 1))
        .unwrap_err();
    assert!(err.contains("not an active relayer"), "{err}");
    // No message stored.
    assert_eq!(bc.state.message_registry.len(), 0);
}

/// The door end to end: a signed transaction through the executor registers
/// the message, charges the fee and advances the nonce.
#[test]
fn active_relayer_registers_through_the_transaction_door() {
    let mut bc = fresh_chain();
    let (keypair, relayer) = bonded_relayer(&mut bc);
    let balance_before = bc.state.get_balance(&relayer);
    let tx = relay_tx(&keypair, relayed_message(relayer, 1));
    assert!(
        tx.is_valid(),
        "a well-formed relay transaction passes the shape check"
    );

    crate::execution::executor::Executor::apply_transaction(&mut bc.state, &tx).unwrap();

    assert_eq!(bc.state.message_registry.len(), 1);
    assert_eq!(bc.state.get_balance(&relayer), balance_before - tx.fee);
    assert_eq!(bc.state.get_nonce(&relayer), 1);
}

/// The transaction signature is the authentication, so the message must
/// name the signer as its sender. Naming another active relayer is the
/// spoof closed, and it stays closed at the new door.
#[test]
fn a_relayed_message_must_name_its_signer_as_sender() {
    let mut bc = fresh_chain();
    let (keypair, relayer) = bonded_relayer(&mut bc);
    let (_, other_relayer) = bonded_relayer(&mut bc);

    // Naming another relayer: refused by the shape check and by the body.
    let spoof = relayed_message(other_relayer, 1);
    assert!(!relay_tx(&keypair, spoof.clone()).is_valid());
    let err = bc
        .state
        .register_relayed_cross_domain_message(&relayer, &spoof)
        .unwrap_err();
    assert!(err.contains("not the transaction signer"), "{err}");

    // A body tampered after the id was computed: the id no longer matches
    // its preimage, so a pre-registered id cannot be reused for a different
    // message.
    let mut tampered = relayed_message(relayer, 1);
    tampered.recipient = addr(0xEF);
    let err = bc
        .state
        .register_relayed_cross_domain_message(&relayer, &tampered)
        .unwrap_err();
    assert!(err.contains("preimage"), "{err}");
    assert_eq!(bc.state.message_registry.len(), 0, "nothing registered");
}

/// The envelope is outside the signing preimage, so the door refuses any
/// bytes there rather than store something a relay could have rewritten.
#[test]
fn a_relayed_message_with_a_sender_envelope_is_refused() {
    let mut bc = fresh_chain();
    let (keypair, relayer) = bonded_relayer(&mut bc);
    let mut msg = relayed_message(relayer, 1);
    msg.sender_public_key = keypair.public_key_bytes().to_vec();
    msg.sender_signature = keypair.sign(&msg.message_id).to_vec();
    let err = bc
        .state
        .register_relayed_cross_domain_message(&relayer, &msg)
        .unwrap_err();
    assert!(err.contains("envelope"), "{err}");
    assert_eq!(bc.state.message_registry.len(), 0);
}

/// the carried class must equal the class the chain derives for the
/// source domain from what its adapter observed.
#[test]
fn a_relayed_message_must_carry_the_class_derived_for_its_source_domain() {
    use crate::crypto::facts::{CryptoFacts, ObservedScheme, QuantumClass};
    use crate::crypto::scheme::SchemeId;
    use crate::domain::types::ConsensusKind;

    let mut bc = fresh_chain();
    let (_, relayer) = bonded_relayer(&mut bc);
    if bc.state.settlement.domains.get(1).is_none() {
        bc.state
            .settlement
            .domains
            .register(crate::domain::default_domain(
                1,
                ConsensusKind::PoS,
                1338,
                "pos",
                0,
            ))
            .expect("source domain registers");
    }

    // Nothing observed on PoS domain 1: fallback derives Classical, so None is refused.
    let lie = relayed_message(relayer, 1).with_source_quantum_class(None);
    let err = bc
        .state
        .register_relayed_cross_domain_message(&relayer, &lie)
        .unwrap_err();
    assert!(err.contains("derives"), "{err}");

    // A BLS-only domain is classical; a message labelled hash is refused,
    // the one labelled classical is accepted.
    let mut facts = CryptoFacts::new();
    facts.record(ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG));
    bc.state.settlement.domains.record_observed(1, &facts);
    let hidden = relayed_message(relayer, 2).with_source_quantum_class(Some(QuantumClass::Hash));
    assert!(bc
        .state
        .register_relayed_cross_domain_message(&relayer, &hidden)
        .is_err());
    let none = relayed_message(relayer, 3).with_source_quantum_class(None);
    assert!(bc
        .state
        .register_relayed_cross_domain_message(&relayer, &none)
        .is_err());
    let honest =
        relayed_message(relayer, 4).with_source_quantum_class(Some(QuantumClass::Classical));
    bc.state
        .register_relayed_cross_domain_message(&relayer, &honest)
        .expect("the derived class is accepted");
    assert_eq!(bc.state.message_registry.len(), 1);
}

#[test]
fn unobserved_classical_domain_is_gated_under_quantum_alarm() {
    use crate::crypto::facts::QuantumClass;
    use crate::domain::types::ConsensusKind;
    use crate::security::quantum_canary::{CanaryClaim, CanaryId};

    let mut bc = fresh_chain();
    let (_, relayer) = bonded_relayer(&mut bc);
    let mut attest_dom = crate::domain::default_domain(
        9,
        ConsensusKind::AiInference,
        9009,
        crate::domain::types::AI_INFERENCE_ADAPTER,
        0,
    );
    attest_dom.bridge_enabled = true;
    attest_dom.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
    bc.state
        .settlement
        .domains
        .register(attest_dom)
        .expect("register attestation domain");

    let build_from_attest = |nonce: u64, class: Option<QuantumClass>| {
        CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 9,
            target_domain: 2,
            source_height: 5,
            event_index: 0,
            nonce,
            sender: relayer,
            recipient: addr(0xEE),
            payload_hash: [7u8; 32],
            kind: MessageKind::Custom(b"relayed".to_vec()),
            expiry_height: 200,
        })
        .with_source_quantum_class(class)
    };

    // An unobserved attestation domain falls back to Classical, refusing None.
    assert!(bc
        .state
        .register_relayed_cross_domain_message(&relayer, &build_from_attest(1, None))
        .is_err());

    // Activate Watch alarm (Ecc192): unanchored Classical intake is held.
    bc.state.current_block_height = 20;
    bc.state.settlement.quantum.force_solved(
        CanaryId::Ecc192,
        CanaryClaim {
            commit_height: 19,
            claimer: relayer,
            accepted_height: 20,
        },
    );
    let watch_err = bc
        .state
        .register_relayed_cross_domain_message(
            &relayer,
            &build_from_attest(2, Some(QuantumClass::Classical)),
        )
        .expect_err("Watch must hold unanchored Classical domain intake");
    assert!(watch_err.contains("quantum alarm"), "{watch_err}");

    // Escalate to Restrict (Ecc256): Classical intake is refused outright.
    bc.state.current_block_height = 21;
    bc.state.settlement.quantum.force_solved(
        CanaryId::Ecc224,
        CanaryClaim {
            commit_height: 20,
            claimer: relayer,
            accepted_height: 21,
        },
    );
    let restrict_err = bc
        .state
        .register_relayed_cross_domain_message(
            &relayer,
            &build_from_attest(3, Some(QuantumClass::Classical)),
        )
        .expect_err("Restrict must refuse Classical domain intake");
    assert!(restrict_err.contains("quantum alarm"), "{restrict_err}");
}

#[test]
fn a_relayed_message_past_its_expiry_is_refused() {
    let mut bc = fresh_chain();
    let (_, relayer) = bonded_relayer(&mut bc);
    // `relayed_message` expires at height 100.
    bc.state.current_block_height = 101;
    let err = bc
        .state
        .register_relayed_cross_domain_message(&relayer, &relayed_message(relayer, 1))
        .unwrap_err();
    assert!(err.contains("expired"), "{err}");
    assert_eq!(bc.state.message_registry.len(), 0);
}

#[test]
fn slashed_relayer_cannot_submit_cross_domain_message() {
    let mut bc = fresh_chain();
    let relayer = addr(0x03);
    bc.state.add_balance(&relayer, 5_000);
    bc.state.bond_relayer(&relayer, 2_000).unwrap();
    // Slash the relayer role fully.
    bc.state
        .registry
        .slash(
            relayer,
            roles::RELAYER,
            crate::registry::SlashingCondition::MaliciousBehaviour,
            FIXED_POINT_SCALE,
        )
        .unwrap();
    assert!(!bc.state.registry.is_active_relayer(&relayer));

    let err = bc
        .state
        .register_relayed_cross_domain_message(&relayer, &relayed_message(relayer, 1))
        .unwrap_err();
    assert!(err.contains("not an active relayer"), "{err}");
}

#[test]
fn unbonding_relayer_can_still_submit() {
    // Decision: unbonding is an exit process, not a punishment; the stake is
    // Still locked and slashable, so the relayer may keep relaying.
    let mut bc = fresh_chain();
    let (_, relayer) = bonded_relayer(&mut bc);
    bc.state
        .registry
        .begin_unbonding(relayer, roles::RELAYER, 0)
        .unwrap();
    assert!(bc.state.registry.is_active_relayer(&relayer));
    bc.state
        .register_relayed_cross_domain_message(&relayer, &relayed_message(relayer, 1))
        .unwrap();
    assert_eq!(bc.state.message_registry.len(), 1);
}

#[test]
fn system_bridge_path_bypasses_relayer_gate() {
    // The internal primitive (used by bridge lock/burn events) must NOT require
    // Relayer registration - those messages come from authorized on-chain logic.
    let mut bc = fresh_chain();
    bc.submit_cross_domain_message(relayed_message(addr(0x05), 1))
        .unwrap();
    assert_eq!(bc.state.message_registry.len(), 1);
}

// --- 2. Liveness ------------------------------------------------------------

fn state_with_validator(v: Address, stake: u64) -> AccountState {
    let mut state = AccountState::new();
    state.add_validator(v, stake);
    state.sync_validator_registration(&v);
    state
}

#[test]
fn consecutive_liveness_failures_trigger_suspension() {
    let v = addr(0x21);
    let mut state = state_with_validator(v, 10_000);
    let k = state.registry.params().liveness_max_missed_epochs;

    let none: HashSet<Address> = HashSet::new();
    for e in 1..k {
        assert!(state.record_liveness_epoch(e, &none).is_empty());
    }
    assert!(state.registry.is_active(&v, roles::VALIDATOR));
    let suspended = state.record_liveness_epoch(k, &none);
    assert_eq!(suspended, vec![v]);
    assert!(state.liveness.is_suspended(&v));
    assert_eq!(
        state.registry.get(&v, roles::VALIDATOR).unwrap().stake,
        10_000
    );
}

#[test]
fn liveness_suspension_recorded_through_blockchain_flow() {
    let mut bc = fresh_chain();
    set_legacy_liveness_flag(&mut bc);
    let v = addr(0x2A);
    bc.state.add_validator(v, 10_000);
    bc.state.sync_validator_registration(&v);
    let k = bc.state.registry.params().liveness_max_missed_epochs;

    let mut present: HashSet<Address> = bc.state.validators.keys().copied().collect();
    present.remove(&v);
    for e in 1..k {
        assert_eq!(bc.record_liveness_epoch(e, &present), 0);
    }
    assert_eq!(bc.record_liveness_epoch(k, &present), 1);
    let validator = bc.state.validators.get(&v).expect("still a validator");
    assert!(!validator.jailed && !validator.slashed);
    assert!(bc.state.liveness.is_suspended(&v));
    assert_eq!(
        bc.state.registry.get(&v, roles::VALIDATOR).unwrap().stake,
        10_000
    );
}

#[test]
fn liveness_counter_resets_on_participation() {
    let mut state = state_with_validator(addr(0x22), 10_000);
    let v = addr(0x22);
    let k = state.registry.params().liveness_max_missed_epochs;
    let none: HashSet<Address> = HashSet::new();
    let mut present: HashSet<Address> = HashSet::new();
    present.insert(v);

    for e in 1..k {
        state.record_liveness_epoch(e, &none);
    }
    assert_eq!(state.liveness.missed_count(&v), k - 1);
    // Participation resets the streak.
    state.record_liveness_epoch(k, &present);
    assert_eq!(state.liveness.missed_count(&v), 0);
}

#[test]
fn liveness_absence_never_cuts_stake() {
    // Liveness tracking: whatever the old liveness ratio was configured to, absence
    // suspends and leaves the stake exactly where it was.
    let mut bc = fresh_chain();
    set_legacy_liveness_flag(&mut bc);
    let v = addr(0x23);
    let stake = 10_000u64;
    bc.state.add_validator(v, stake);
    bc.state.sync_validator_registration(&v);
    let k = bc.state.registry.params().liveness_max_missed_epochs;

    let none: HashSet<Address> = HashSet::new();
    for e in 1..=k {
        bc.record_liveness_epoch(e, &none);
    }
    let member = bc.state.registry.get(&v, roles::VALIDATOR).unwrap();
    assert_eq!(member.stake, stake, "absence must never slash the stake");
    assert!(bc.state.liveness.is_suspended(&v));
}

// --- 3. Relayed registration is a transaction -------------------------------

/// A relayed message reaches the registry in block, through the executor.
///
/// The out-of-block door inserted into `message_registry`, which is folded into
/// the state root: a node that served the call and a node that did not disagreed
/// until a state sync. The `CrossDomainMessage` transaction carries the same
/// gates into block execution, and this drives that exact path.
#[test]
fn a_relayed_message_is_registered_by_the_executor_inside_a_block() {
    use crate::core::transaction::TransactionType;
    use crate::execution::executor::Executor;

    let mut bc = fresh_chain();
    let keypair = crate::crypto::primitives::KeyPair::generate().unwrap();
    let relayer = Address::from(keypair.public_key_bytes());
    bc.state.add_balance(&relayer, 5_000);
    bc.state.bond_relayer(&relayer, 2_000).unwrap();
    let message = signed_relayed_message(&keypair, 1);
    let mut state = bc.state.clone();
    // The transaction is signed by the relayer: it pays the fee and it is the
    // actor the gate names, while the message carries its own sender signature.
    let tx = crate::core::transaction::Transaction::new_with_chain_id(
        relayer,
        Address::zero(),
        0,
        state.base_fee,
        0,
        Vec::new(),
        45262,
        TransactionType::CrossDomainMessage(message),
    );
    Executor::apply_transaction(&mut state, &tx).expect("the message registers in block");
    assert_eq!(
        state.message_registry.len(),
        1,
        "the registration is consensus state, written by execution"
    );
    assert_eq!(state.get_nonce(&relayer), 1, "the fee and nonce are paid");

    // An inactive relayer is refused by the same execution.
    let stranger = crate::crypto::primitives::KeyPair::generate().unwrap();
    let stranger_addr = Address::from(stranger.public_key_bytes());
    let mut unsigned_state = bc.state.clone();
    // Funded, so the refusal names the relayer gate rather than the fee.
    unsigned_state.add_balance(&stranger_addr, 1_000);
    let bad = crate::core::transaction::Transaction::new_with_chain_id(
        stranger_addr,
        Address::zero(),
        0,
        unsigned_state.base_fee,
        0,
        Vec::new(),
        45262,
        TransactionType::CrossDomainMessage(signed_relayed_message(&stranger, 2)),
    );
    let err = Executor::apply_transaction(&mut unsigned_state, &bad).unwrap_err();
    assert!(err.contains("not an active relayer"), "{err}");
    assert_eq!(
        unsigned_state.message_registry.len(),
        0,
        "a refused relay writes nothing"
    );

    // A value-carrying message transaction is refused before anything moves.
    let mut value_state = bc.state.clone();
    let mut carrying = crate::core::transaction::Transaction::new_with_chain_id(
        relayer,
        Address::zero(),
        1,
        value_state.base_fee,
        0,
        Vec::new(),
        45262,
        TransactionType::CrossDomainMessage(signed_relayed_message(&keypair, 3)),
    );
    carrying.amount = 1;
    let err = Executor::apply_transaction(&mut value_state, &carrying).unwrap_err();
    assert!(err.contains("moves no value"), "{err}");
    assert_eq!(value_state.message_registry.len(), 0);
}
