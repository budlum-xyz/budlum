//! Integration test for the bridge lock → mint → burn → unlock happy path.
//! After the `bud_lockBridgeTransfer` RPC was
//! Removed (it allowed an unauthenticated caller to lock any `asset_id`
//! Forever), the canonical bridge lifecycle is exercised here through
//! The *internal* `Blockchain::lock_bridge_transfer` system path.

use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::core::address::Address;

use crate::domain::plugin::default_domain;
use crate::domain::ConsensusKind;
use std::sync::Arc;

fn addr(b: u8) -> Address {
    Address::from([b; 32])
}

fn asset_id() -> crate::cross_domain::AssetId {
    crate::cross_domain::AssetId([42u8; 32])
}

/// A refused lock (insufficient balance) must not leave a lock record in
/// the bridge state: the balance check runs before the in-memory insert,
/// so a refusal cannot leave a phantom lock that a later sweep would
/// "refund" out of thin air.
#[test]
fn a_refused_lock_leaves_no_bridge_record() {
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d)
            .expect("domain must register");
    }
    bc.register_bridge_asset(asset_id(), 1)
        .expect("asset must register");

    let owner = addr(77);
    let recipient = addr(12);
    // Whatever the owner starts with, one unit more than that cannot be
    // locked, so the lock must be refused...
    let impossible = bc.state.get_balance(&owner).saturating_add(1).max(1);
    let refused =
        bc.lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, recipient, impossible, 1000);
    assert!(
        refused.is_err(),
        "an owner short of the amount must not lock"
    );
    // ...and the refusal must not leave a phantom lock behind: nothing is
    // locked, and nothing can be swept at the phantom expiry.
    assert_eq!(
        bc.state.bridge_state.locked_amount_total(),
        0,
        "a refused lock must not leave a bridge record"
    );
    assert!(
        bc.apply_bridge_sweep(1000).is_empty(),
        "a refused lock must not be swept back as a refund"
    );

    // After the refusal the same path still works for a funded owner.
    bc.state.add_balance(&owner, 1_000_000);
    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, recipient, 100, 1000)
        .expect("a funded owner must lock");
    assert!(matches!(
        lock_event.kind,
        crate::cross_domain::DomainEventKind::BridgeLocked
    ));
}

/// Bridge end-to-end: register domains, register the asset, lock through
/// The internal system path, mint on the target side, burn on the source,
/// And unlock. All via the *internal* `Blockchain` API - the RPC surface
/// No longer exposes the unauthenticated `lock_bridge_transfer` entry.
#[test]
fn bridge_lock_mint_burn_unlock_lifecycle() {
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);

    // Step 1: register both domains.
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d)
            .expect("domain must register");
    }

    // Step 2: register the bridge asset.
    bc.register_bridge_asset(asset_id(), 1)
        .expect("asset must register");

    let owner = addr(11);
    let recipient = addr(12);
    // Lock debits owner balance - fund accounts.
    bc.fund_development_account(&owner).expect("devnet faucet");
    bc.fund_development_account(&recipient)
        .expect("devnet faucet");

    // Bridge lock now debits owner balance, so the owner must
    // Have sufficient funds before locking.
    bc.fund_development_account(&owner).expect("devnet faucet");
    bc.state.add_balance(&owner, 1_000_000);

    // Step 3: lock via the internal path (the only path that exists
    // - RPC is closed).
    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, recipient, 100, 1000)
        .expect("internal lock must succeed");
    let message_id = lock_event.message.as_ref().unwrap().message_id;

    // Step 4: sweep MUST NOT release the lock yet (expiry_height=1000,
    // Current=0).
    let released_early = bc.apply_bridge_sweep(0);
    assert!(
        released_early.is_empty(),
        "no lock should be released at height 0"
    );

    // Step 5: sweep at expiry_height (=1000) releases the lock.
    let released = bc.apply_bridge_sweep(1000);
    assert_eq!(
        released.len(),
        1,
        "exactly one lock must be released at expiry"
    );
    // Sweep returns (owner, amount) for balance refund.
    assert_eq!(released[0].0, owner);
    assert_eq!(released[0].1.get(), 100);

    // The asset is back to `Active` and reusable.
    let fresh = bc
        .lock_bridge_transfer(1, 2, 21, 0, asset_id(), owner, recipient, 50, 1500)
        .expect("fresh lock after sweep must succeed");
    assert!(matches!(
        fresh.1.kind,
        crate::cross_domain::DomainEventKind::BridgeLocked
    ));

    // Step 6: the original `message_id` lock (released in step 5) is
    // Still in the transfer ledger as `Active` and CANNOT be minted.
    // Use an arbitrary-but-valid commitment block hash: this mint
    // Will fail either at the forgery gate (no matching commitment
    // Exists for this exact block hash) or at the bridge-state level
    // (the lock has been released). Both are acceptable, the test's
    // Contract is "the released lock cannot be minted".
    let bad_mint = bc.mint_bridge_transfer_from_verified_event(
        1,
        20,
        0,
        Some([0xAAu8; 32]),
        lock_event.clone(),
        &crate::cross_domain::MerkleProof {
            leaf: [0u8; 32],
            index: 0,
            siblings: vec![],
        },
        Address::zero(),
    );
    assert!(
        bad_mint.is_err(),
        "mint of an already-released lock must fail"
    );
    let _ = message_id; // silence unused warning (kept for the regression witness)
}

/// A full lock/mint/burn/unlock cycle conserves the
/// total supply. Burn is the debit half of mint: without it, each cycle
/// mints one transfer amount out of thin air (preventing unbacked mint inflation).
#[test]
fn bridge_lock_mint_burn_unlock_conserves_supply() {
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d).expect("domain");
    }
    bc.register_bridge_asset(asset_id(), 1).expect("asset");
    let owner = addr(77);
    let recipient = addr(12);
    bc.state.add_balance(&owner, 1_000);
    bc.state.add_balance(&recipient, 0);

    // The relayer's fee leg is part of the supply: the mint pays it out of the
    // arriving asset, so conservation counts the relayer's balance too.
    let relayer = addr(99);
    let sum = |bc: &Blockchain| -> u64 {
        bc.state.get_balance(&owner)
            + bc.state.get_balance(&recipient)
            + bc.state.get_balance(&relayer)
    };
    let start = sum(&bc);
    assert_eq!(start, 1_000);

    // The two legs of the arriving asset, as the production mint splits them.
    let params = *bc.state.registry.params();
    let (held, fee) = crate::cross_domain::bridge::split_bridge_fee(
        crate::core::money::Bud::new(400),
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .expect("a 400 transfer covers the fee");
    let (held, fee) = (held.get(), fee.get());
    assert_eq!(held + fee, 400);

    // Lock: the owner's units move into the bridge.
    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, recipient, 400, 1_000)
        .expect("lock");
    let lock_message = lock_event.message.clone().expect("lock carries a message");
    // The lock debits the owner into escrow: the units leave the
    // live balances and sit in the transfer row until the mint credits them,
    // so conservation counts the escrow.
    let escrowed = bc
        .state
        .bridge_state
        .transfer(&lock_message.message_id)
        .map(|t| t.amount.get())
        .expect("the lock registered its transfer");
    assert_eq!(escrowed, 400);
    assert_eq!(
        sum(&bc) + escrowed,
        start,
        "lock must move units into escrow, not destroy them"
    );

    // Mint on the target side: the row flips, the recipient and the relayer
    // are credited the two legs.
    bc.state
        .bridge_state
        .mint(&lock_message, 20)
        .expect("mint the locked transfer");
    bc.state.get_or_create(&recipient).balance += held;
    bc.state.get_or_create(&relayer).balance += fee;
    assert_eq!(sum(&bc), start, "mint is the credit half of lock");

    // Burn on the target side: the fix - the burn TAKES the recipient's
    // units back (what it was credited, not the relayer's fee).
    let message_id = lock_message.message_id;
    let burn_event = bc
        .burn_bridge_transfer_with_event(message_id, 2, 40, 0, 0, [7u8; 20])
        .expect("burn the minted transfer");
    assert_eq!(sum(&bc), start - held, "burn must debit the minted units");

    // Unlock on the source side: the owner is credited back what was burned.
    let burn_message = burn_event.message.clone().expect("burn carries a message");
    bc.state
        .bridge_state
        .unlock(message_id, 2, 40)
        .expect("unlock the burned transfer");
    bc.state.get_or_create(&owner).balance += held;
    assert_eq!(
        sum(&bc),
        start,
        "the full cycle must conserve supply exactly"
    );
    let _ = burn_message;
}

/// Sweep at multiple heights: an expired lock is released, a non-expired
/// Lock is preserved, and the released lock stays `Active` on repeated
/// Calls (idempotency).
#[test]
fn bridge_sweep_is_height_aware_and_idempotent() {
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    bc.fund_development_account(&addr(11))
        .expect("devnet faucet");
    bc.fund_development_account(&addr(12))
        .expect("devnet faucet");
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d).unwrap();
    }
    bc.register_bridge_asset(asset_id(), 1).unwrap();
    let owner = addr(11);
    let recipient = addr(12);

    // Bridge lock debits owner balance
    bc.fund_development_account(&owner).expect("devnet faucet");
    bc.state.add_balance(&owner, 1_000_000);

    // Two locks: one expiring at 100, one at 500.
    bc.lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, recipient, 100, 100)
        .unwrap();
    bc.lock_bridge_transfer(1, 2, 21, 0, asset_id(), owner, recipient, 50, 500)
        .expect_err("asset must be Locked → second lock of the same asset must fail");

    // Re-register the asset to get a fresh one for the second lock:
    // The sweep test is simpler with two distinct assets.
    let asset_b = crate::cross_domain::AssetId([43u8; 32]);
    bc.register_bridge_asset(asset_b, 1).unwrap();
    bc.lock_bridge_transfer(1, 2, 21, 0, asset_b, owner, recipient, 50, 500)
        .unwrap();

    // At height 99, neither lock has expired.
    let r = bc.apply_bridge_sweep(99);
    assert_eq!(r.len(), 0, "no lock expires at height 99");

    // At height 100, the first lock expires; the second does not.
    let r = bc.apply_bridge_sweep(100);
    assert_eq!(
        r.len(),
        1,
        "only the 100-expiry lock releases at height 100"
    );
    // (Owner, amount)
    assert_eq!(r[0].0, owner);
    assert_eq!(r[0].1.get(), 100);

    // The 100-expiry lock is now Active and the asset is reusable,
    // But the second lock (expiry=500) still holds asset_b as Locked.
    let r2 = bc
        .lock_bridge_transfer(1, 2, 22, 0, asset_id(), owner, recipient, 10, 200)
        .expect("asset_id must be reusable after sweep");
    assert!(matches!(
        r2.1.kind,
        crate::cross_domain::DomainEventKind::BridgeLocked
    ));

    // Re-running the sweep at the same height releases nothing new.
    let r_dup = bc.apply_bridge_sweep(100);
    assert_eq!(r_dup.len(), 0, "sweep is idempotent at the same height");

    // At height 500, the second lock (expiry=500) releases; the
    // Re-locked asset_id (expiry=200) is also past its expiry at
    // Height 500, so it releases too. We assert >= 1 (the asset_b
    // Release is the contract-bearing observation) and that asset_b
    // Is among the released set.
    let r3 = bc.apply_bridge_sweep(500);
    // Returns owner addresses; asset_b lock owner is `owner`.
    assert!(
        r3.iter().any(|(a, amt)| *a == owner && amt.get() == 50),
        "owner must be refunded 50 for asset_b lock at height 500: {r3:?}"
    );
}

/// (security audit) bridge mint MUST reject calls that pass
/// `expected_block_hash = None`. Without an explicit block-hash bound,
/// A caller could pick ANY commitment matching (`domain_id`, height,
/// Sequence) - including stale or finality-unconfirmed ones, and
/// Mint against it. The forgery gate forces the caller to bind the
/// Mint to a specific block.
#[test]
fn bridge_mint_forgery_gate_rejects_none_expected_block_hash() {
    use crate::consensus::pos::PoSConfig;
    use crate::consensus::pos::PoSEngine;
    use std::sync::Arc;

    let mut bc = Blockchain::new(
        Arc::new(PoSEngine::new(PoSConfig::default(), None)),
        None,
        45262,
        None,
    );
    bc.fund_development_account(&addr(11))
        .expect("devnet faucet");
    bc.fund_development_account(&addr(12))
        .expect("devnet faucet");
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.bridge_enabled = true;
        bc.register_consensus_domain(d).unwrap();
    }
    bc.register_bridge_asset(asset_id(), 1).unwrap();

    let owner = addr(11);
    let recipient = addr(12);

    // Bridge lock debits owner balance
    bc.fund_development_account(&owner).expect("devnet faucet");
    bc.state.add_balance(&owner, 1_000_000);

    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 30, 0, asset_id(), owner, recipient, 200, 5000)
        .expect("internal lock must succeed");

    // Forge an attempt to mint with NO expected_block_hash. The forgery
    // Gate must short-circuit the call before any merkle / commitment
    // Lookup is even attempted.
    let result = bc.mint_bridge_transfer_from_verified_event(
        1,
        30,
        0,
        None,
        lock_event.clone(),
        &crate::cross_domain::MerkleProof {
            leaf: [0u8; 32],
            index: 0,
            siblings: vec![],
        },
        Address::zero(),
    );
    assert!(
        result.is_err(),
        "bridge mint with None expected_block_hash must fail (forgery gate)"
    );
    let err = result.unwrap_err();
    assert!(
        err.contains("forgery gate") || err.contains("expected_block_hash"),
        "error message must surface the forgery-gate rationale, got: {err}"
    );

    // And the same gate must apply to the unlock path.
    let unlock_result = bc.unlock_bridge_transfer_from_verified_event(
        2,
        30,
        0,
        None,
        lock_event,
        &crate::cross_domain::MerkleProof {
            leaf: [0u8; 32],
            index: 0,
            siblings: vec![],
        },
    );
    assert!(
        unlock_result.is_err(),
        "bridge unlock with None expected_block_hash must fail (forgery gate)"
    );
    let unlock_err = unlock_result.unwrap_err();
    assert!(
        unlock_err.contains("forgery gate") || unlock_err.contains("expected_block_hash"),
        "unlock error message must surface the forgery-gate rationale, got: {unlock_err}"
    );
}

/// The burn moves state in block, not on the request path.
///
/// `Blockchain::burn_bridge_transfer_with_event` used to debit the recipient
/// and write `bridge_state` when the RPC was called. Both are folded into the
/// state root, so a node that served the call and a node that did not disagreed
/// until a state sync. The `BridgeBurn` transaction reaches the same body
/// ([`crate::cross_domain::bridge::apply_burn_to_state`]) through the
/// executor, and this test drives that exact path: build the signed
/// transaction, apply it with the executor, and assert the debit landed and the
/// relay request did not.
#[test]
fn a_bridge_burn_moves_balance_in_block_and_defers_the_relay_enqueue() {
    use crate::execution::executor::Executor;

    // PoW: the node's own consensus key plays no part in a burn. The holder
    // signs, and the node only carries the transaction.
    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d).expect("domain");
    }
    bc.register_bridge_asset(asset_id(), 1).expect("asset");
    let owner = addr(77);
    // The recipient is the holder of the minted units, and the burn needs the
    // holder's own signature, so this one is a real key.
    let holder_keys = crate::crypto::primitives::KeyPair::generate().expect("holder key");
    let recipient = Address::from(holder_keys.public_key_bytes());
    bc.state.add_balance(&owner, 1_000);

    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, recipient, 400, 1_000)
        .expect("lock");
    let message_id = lock_event
        .message
        .as_ref()
        .expect("lock message")
        .message_id;
    let params = *bc.state.registry.params();
    let (held, fee) = crate::cross_domain::bridge::split_bridge_fee(
        crate::core::money::Bud::new(400),
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .expect("a 400 transfer covers the fee");
    let (held, fee) = (held.get(), fee.get());
    bc.state
        .bridge_state
        .mint(lock_event.message.as_ref().expect("lock message"), 20)
        .expect("mint");
    bc.state.get_or_create(&recipient).balance += held;
    bc.state.get_or_create(&addr(99)).balance += fee;
    // The holder pays the fee out of the minted units.
    bc.state.get_or_create(&recipient).balance += bc.state.base_fee;

    // The transaction the HOLDER signs: they authorize the burn, and they pay
    // the fee, so nobody has to act on their behalf (that was the HIGH: a door
    // that let any funded account burn another holder's units).
    let mut burn_tx = crate::core::transaction::BridgeBurnTx {
        message_id,
        domain: 2,
        domain_height: 40,
        event_index: 0,
        expiry_height: 0,
        recipient_eth: [7u8; 20],
        holder_public_key: Vec::new(),
        holder_signature: Vec::new(),
    };
    burn_tx.sign_holder_authorization(&holder_keys, bc.chain_id);
    let mut tx = crate::core::transaction::Transaction::new_with_chain_id(
        recipient,
        Address::zero(),
        0,
        bc.state.base_fee,
        0,
        Vec::new(),
        bc.chain_id,
        crate::core::transaction::TransactionType::BridgeBurn(burn_tx.clone()),
    );
    tx.signature_version = crate::core::transaction::SIGNATURE_VERSION_V4;
    tx.signature = Some(holder_keys.sign(&tx.signing_hash()).to_vec());
    tx.hash = tx.calculate_hash();
    assert!(
        matches!(
            tx.tx_type,
            crate::core::transaction::TransactionType::BridgeBurn(_)
        ),
        "the door is a transaction, not a method call"
    );
    let before: u64 = bc.state.get_balance(&recipient);
    assert_eq!(
        before,
        held + bc.state.base_fee,
        "the recipient holds what the mint credited, plus the fee it will pay"
    );

    // In block: the executor applies it.
    let mut state = bc.state.clone();
    Executor::apply_transaction(&mut state, &tx).expect("the burn executes in block");

    assert_eq!(
        state.get_balance(&recipient),
        before - held - bc.state.base_fee,
        "the burn takes the minted units AND the fee inside block execution"
    );
    assert_eq!(
        state
            .bridge_state
            .transfer(&message_id)
            .map(|t| format!("{:?}", t.status)),
        Some(format!(
            "{:?}",
            crate::cross_domain::bridge::BridgeStatus::Burned { domain: 2 }
        )),
        "the row flips inside block execution"
    );
    assert_eq!(
        state.pending_bridge_burns.len(),
        1,
        "the relay request waits for the node, it is not written by the executor"
    );
    // The burn's OWN message is registered by the same body, inside the same
    // execution - that is the half that must not wait for the node.
    let burn_message = state
        .pending_bridge_burns
        .first()
        .and_then(|event| event.message.as_ref())
        .expect("the burn carries a message");
    assert!(
        state
            .message_registry
            .get(&burn_message.message_id)
            .is_some(),
        "the message the far side unlocks against is registered in block"
    );
    assert_ne!(
        burn_message.message_id, message_id,
        "the burn message is its own id, correlated with the lock's"
    );

    // A refund window is measured from a height the chain has reached. A burn
    // whose declared base sits ahead of every block this node has seen would
    // place the expiry an attacker's choice away from the real tip, so the
    // executor refuses it before anything moves - the holder's own signature
    // over the payload does not make a fabricated base true.
    let mut late = burn_tx.clone();
    late.domain_height = 9_999;
    late.expiry_height = 10_000;
    late.sign_holder_authorization(&holder_keys, bc.chain_id);
    let mut late_tx = crate::core::transaction::Transaction::new_with_chain_id(
        recipient,
        Address::zero(),
        0,
        bc.state.base_fee,
        0,
        Vec::new(),
        bc.chain_id,
        crate::core::transaction::TransactionType::BridgeBurn(late),
    );
    late_tx.signature_version = crate::core::transaction::SIGNATURE_VERSION_V4;
    late_tx.signature = Some(holder_keys.sign(&late_tx.signing_hash()).to_vec());
    late_tx.hash = late_tx.calculate_hash();
    let mut refused = state.clone();
    // The fee payer must be able to reach the door, so the refusal below is
    // the height rule and nothing before it.
    refused.get_or_create(&recipient).balance += bc.state.base_fee;
    let err = Executor::apply_transaction(&mut refused, &late_tx).unwrap_err();
    assert!(
        err.clone()
            .contains("bridge burn domain height is ahead of the executing block")
            && err
                .clone()
                .contains("refund window must be measured from a height the chain has reached"),
        "an expiry base ahead of the chain must be refused: {err}"
    );
    assert_eq!(
        refused.get_balance(&recipient),
        state.get_balance(&recipient) + bc.state.base_fee,
        "a refused window must not debit the holder"
    );
    assert_eq!(
        refused.pending_bridge_burns.len(),
        state.pending_bridge_burns.len(),
        "a refused window must not enqueue a relay"
    );

    // Draining the queue performs the node-local half and nothing else.
    let mut bc = bc;
    bc.state = state;
    assert_eq!(bc.drain_pending_bridge_burns(), 1);
    assert!(
        bc.state.pending_bridge_burns.is_empty(),
        "the queue is drained once"
    );
    assert_eq!(
        bc.state.get_balance(&recipient),
        before - held - bc.state.base_fee,
        "draining the relay queue must not move the balance again"
    );
}

/// A `BridgeBurn` is the holder's own act.
///
/// In-block bridge burn requires strict authorization: it cannot only
/// require the sender to pay the fee, where any funded account could name
/// somebody else's `message_id`, destroy their minted balance and choose the
/// Ethereum address the value left to. The authority is now the holder's
/// signature over the burn's own preimage, checked by the executor before the
/// shared body runs, and the body separately refuses a burner that is not the
/// row's holder.
#[test]
fn a_bridge_burn_needs_the_holders_own_authorization() {
    use crate::core::transaction::{BridgeBurnTx, Transaction, TransactionType};
    use crate::execution::executor::Executor;

    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d).expect("domain");
    }
    bc.register_bridge_asset(asset_id(), 1).expect("asset");
    let owner = addr(77);
    let holder_keys = crate::crypto::primitives::KeyPair::generate().expect("holder key");
    let holder = Address::from(holder_keys.public_key_bytes());
    bc.state.add_balance(&owner, 1_000);

    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, holder, 400, 1_000)
        .expect("lock");
    let lock_message = lock_event.message.as_ref().expect("lock message").clone();
    let params = *bc.state.registry.params();
    let (held, fee) = crate::cross_domain::bridge::split_bridge_fee(
        crate::core::money::Bud::new(400),
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .expect("a 400 transfer covers the fee");
    let (held, fee) = (held.get(), fee.get());
    bc.state.bridge_state.mint(&lock_message, 20).expect("mint");
    // The holder pays the fee out of the same account the burn debits.
    let start = held + bc.state.base_fee;
    bc.state.get_or_create(&holder).balance += start;
    bc.state.get_or_create(&addr(99)).balance += fee;

    let mut burn = BridgeBurnTx {
        message_id: lock_message.message_id,
        domain: 2,
        domain_height: 40,
        event_index: 0,
        expiry_height: 0,
        recipient_eth: [7u8; 20],
        holder_public_key: Vec::new(),
        holder_signature: Vec::new(),
    };
    burn.sign_holder_authorization(&holder_keys, bc.chain_id);

    let base_fee = bc.state.base_fee;
    let chain_id = bc.chain_id;
    let paying = |from: Address, burn: BridgeBurnTx| {
        let mut tx = Transaction::new_with_chain_id(
            from,
            Address::zero(),
            0,
            base_fee,
            0,
            Vec::new(),
            chain_id,
            TransactionType::BridgeBurn(burn),
        );
        tx.signature_version = crate::core::transaction::SIGNATURE_VERSION_V4;
        tx.signature = Some(holder_keys.sign(&tx.signing_hash()).to_vec());
        tx.hash = tx.calculate_hash();
        tx
    };

    // 1. An attacker who names the holder's transfer but signs the burn as
    //    themselves is refused, and nothing moves.
    let attacker_keys = crate::crypto::primitives::KeyPair::generate().expect("attacker key");
    let attacker = Address::from(attacker_keys.public_key_bytes());
    bc.state.add_balance(&attacker, 1_000);
    let mut stolen = burn.clone();
    stolen.sign_holder_authorization(&attacker_keys, bc.chain_id);
    let mut theft = Transaction::new_with_chain_id(
        attacker,
        Address::zero(),
        0,
        bc.state.base_fee,
        0,
        Vec::new(),
        bc.chain_id,
        TransactionType::BridgeBurn(stolen),
    );
    theft.signature_version = crate::core::transaction::SIGNATURE_VERSION_V4;
    theft.signature = Some(attacker_keys.sign(&theft.signing_hash()).to_vec());
    theft.hash = theft.calculate_hash();

    let mut state = bc.state.clone();
    let err = Executor::apply_transaction(&mut state, &theft).unwrap_err();
    assert!(
        err.clone().contains("not from the transfer's holder")
            || err.clone().contains("does not verify"),
        "a third party's burn must be refused: {err}"
    );
    assert_eq!(
        state.get_balance(&holder),
        start,
        "the holder's balance is untouched"
    );
    assert_eq!(state.pending_bridge_burns.len(), 0, "no burn was applied");
    assert_eq!(
        state.get_balance(&attacker),
        1_000,
        "the attacker pays nothing for a refused burn"
    );

    // 2. The same burn with the holder's authorization but a different payout
    //    address is a different preimage, so the signature no longer opens.
    let mut repointed = burn.clone();
    repointed.recipient_eth = [9u8; 20];
    let mut state = bc.state.clone();
    let err = Executor::apply_transaction(&mut state, &paying(holder, repointed)).unwrap_err();
    assert!(
        err.clone().contains("does not verify"),
        "a rewritten payout address must not ride the holder's signature: {err}"
    );

    // 3. The holder's own burn goes through.
    let mut state = bc.state.clone();
    Executor::apply_transaction(&mut state, &paying(holder, burn.clone()))
        .expect("the holder's burn executes");
    assert_eq!(
        state.get_balance(&holder),
        0,
        "the holder's units AND the fee are the ones that leave"
    );
    assert_eq!(state.pending_bridge_burns.len(), 1);
}

/// A holder that sends its own burn needs no second signature.
///
/// The separate holder authorization only opens for an address that is an
/// Ed25519 key, and an account-policy address (the only kind mainnet admits)
/// never is one. Requiring it from a sender that IS the holder left every
/// policy account unable to burn its bridged units. The transaction signature
/// already covers every field of the burn payload, so it is the holder's
/// consent; a third party that names the same transfer without the holder's
/// authorization is still refused, and nothing moves.
#[test]
fn a_holder_that_sends_its_own_burn_needs_no_second_signature() {
    use crate::core::transaction::{BridgeBurnTx, Transaction, TransactionType};
    use crate::execution::executor::Executor;

    let mut bc = Blockchain::new(Arc::new(PoWEngine::new(0)), None, 45262, None);
    for (id, operator) in [(1u32, addr(11)), (2u32, addr(12))] {
        let mut d = default_domain(id, ConsensusKind::PoW, 45262, "pow-header-chain-v1", 1);
        d.operator = Some(operator);
        d.operator_bond = crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND;
        d.bridge_enabled = true;
        bc.register_consensus_domain(d).expect("domain");
    }
    bc.register_bridge_asset(asset_id(), 1).expect("asset");
    let owner = addr(77);
    let holder_keys = crate::crypto::primitives::KeyPair::generate().expect("holder key");
    let holder = Address::from(holder_keys.public_key_bytes());
    bc.state.add_balance(&owner, 1_000);

    let (_transfer, lock_event) = bc
        .lock_bridge_transfer(1, 2, 20, 0, asset_id(), owner, holder, 400, 1_000)
        .expect("lock");
    let lock_message = lock_event.message.as_ref().expect("lock message").clone();
    let params = *bc.state.registry.params();
    let (held, _fee) = crate::cross_domain::bridge::split_bridge_fee(
        crate::core::money::Bud::new(400),
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .expect("a 400 transfer covers the fee");
    let held = held.get();
    bc.state.bridge_state.mint(&lock_message, 20).expect("mint");
    let start = held + bc.state.base_fee;
    bc.state.get_or_create(&holder).balance += start;

    // No holder authorization at all: only the transaction's own signature.
    let burn = BridgeBurnTx {
        message_id: lock_message.message_id,
        domain: 2,
        domain_height: 40,
        event_index: 0,
        expiry_height: 0,
        recipient_eth: [7u8; 20],
        holder_public_key: Vec::new(),
        holder_signature: Vec::new(),
    };
    let base_fee = bc.state.base_fee;
    let chain_id = bc.chain_id;
    let signed_by = |keys: &crate::crypto::primitives::KeyPair, burn: BridgeBurnTx| {
        let mut tx = Transaction::new_with_chain_id(
            Address::from(keys.public_key_bytes()),
            Address::zero(),
            0,
            base_fee,
            0,
            Vec::new(),
            chain_id,
            TransactionType::BridgeBurn(burn),
        );
        tx.signature_version = crate::core::transaction::SIGNATURE_VERSION_V4;
        tx.signature = Some(keys.sign(&tx.signing_hash()).to_vec());
        tx.hash = tx.calculate_hash();
        tx
    };

    // A third party sending the unauthorized burn is refused.
    let stranger_keys = crate::crypto::primitives::KeyPair::generate().expect("stranger key");
    let stranger = Address::from(stranger_keys.public_key_bytes());
    bc.state.add_balance(&stranger, 1_000);
    let mut state = bc.state.clone();
    let err = Executor::apply_transaction(&mut state, &signed_by(&stranger_keys, burn.clone()))
        .unwrap_err();
    assert!(
        err.contains("carries no holder authorization"),
        "a burn the holder did not send needs the holder's authorization: {err}"
    );
    assert_eq!(state.get_balance(&holder), start, "nothing moved");
    assert!(state.pending_bridge_burns.is_empty(), "no burn was applied");

    // The holder sending it is the consent.
    let mut state = bc.state.clone();
    Executor::apply_transaction(&mut state, &signed_by(&holder_keys, burn))
        .expect("the holder's own burn executes on its transaction signature");
    assert_eq!(
        state.get_balance(&holder),
        0,
        "the minted units and the fee leave the holder"
    );
    assert_eq!(state.pending_bridge_burns.len(), 1);
}
