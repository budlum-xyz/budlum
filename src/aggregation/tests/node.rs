//! The aggregation side of a node: a transaction that refers to a claim
//! comes in with the object of that claim, the object is verified once, a
//! tick proves it and the next block carries the frame and the transaction.

use super::chain::{
    aggregator, aggregator_key, chain, genesis, on, producer, recipient, reference_fee, signed,
    wallet, with_reference, Wallet, AMOUNT, CHAIN, FEE,
};
use super::support::{reference_digest, reference_envelope};
use crate::aggregation::agg_key::AggregatorKey;
use crate::aggregation::chain::{claim_domain, decode_gossip_frame};
use crate::aggregation::envelope::Envelope;
use crate::aggregation::node::ObjectRefusal;
use crate::aggregation::object::ObjectError;
use crate::aggregation::pool::Rejection;
use crate::chain::blockchain::Blockchain;
use crate::core::address::Address;
use crate::core::transaction::Transaction;
use crate::network::protocol::{NetworkMessage, MAX_AGG_OBJECT_BYTES};
use budlum_budl::lms::LmsHeight;
use zeroize::Zeroizing;

/// A chain with the layer on, `funded` holding a balance, and the
/// aggregation side running with the key of `seed`.
fn node_with_seed(funded: &[Address], seed: [u8; 32]) -> (Blockchain, Address) {
    let mut chain = chain(genesis(Some(on()), funded));
    let key = AggregatorKey::new(&Zeroizing::new(seed), LmsHeight::H5);
    let address = key.address();
    assert!(chain.enable_aggregator(key).is_some());
    (chain, address)
}

fn node(funded: &[Address], seed: [u8; 32]) -> Blockchain {
    node_with_seed(funded, seed).0
}

/// A transfer of `amount` by `wallet` that refers to the opening numbered
/// `n`, and the envelope of that opening.
fn transfer(wallet: &mut Wallet, nonce: u64, amount: u64, n: u16) -> (Transaction, Envelope) {
    let domain = claim_domain(CHAIN).expect("domain");
    let mut tx = Transaction::new_with_fee(
        wallet.address(),
        recipient(),
        amount,
        FEE,
        nonce,
        Vec::new(),
    );
    tx.chain_id = CHAIN;
    tx.claim_refs = vec![reference_digest(n, domain)];
    wallet.sign(&mut tx);
    let envelope = reference_envelope(n, domain, tx.signing_hash());
    (tx, envelope)
}

/// Hand a transaction and its object to `node`, as a wallet or a peer does.
fn submit(node: &mut Blockchain, pair: &(Transaction, Envelope)) -> Result<bool, ObjectRefusal> {
    node.receive_object(&pair.1.encode(), pair.0.clone())
}

#[test]
fn the_aggregation_side_only_runs_where_the_layer_is_on() {
    let mut sender = wallet(1);
    let mut off = chain(genesis(None, &[sender.address()]));
    assert_eq!(off.enable_aggregator(aggregator_key()), None);
    // Without it a transaction takes the old road, signature and all.
    off.add_transaction(signed(&mut sender, 0, FEE, Vec::new()))
        .expect("pool");
    assert_eq!(off.mempool.len(), 1);
    assert!(off.aggregation_tick().is_empty());
    assert!(off.receive_frame(&[1, 2, 3]).is_err());

    let mut live = chain(genesis(Some(on()), &[sender.address()]));
    assert_eq!(live.enable_aggregator(aggregator_key()), Some(on().tick_ms));
}

#[test]
fn a_transaction_with_its_object_goes_through_the_pool_into_a_block() {
    let mut sender = wallet(1);
    let (mut left, first) = node_with_seed(&[sender.address()], [0xA6; 32]);
    assert_eq!(first, aggregator());
    let mut right = chain(genesis(Some(on()), &[sender.address()]));
    let pair = with_reference(&mut sender, 0, FEE, 0);
    let tx = pair.0.clone();

    // The mempool does not take it alone: it uses a claim.
    assert!(left.add_transaction(tx.clone()).is_err());
    assert_eq!(submit(&mut left, &pair), Ok(true));
    assert_eq!(left.mempool.len(), 0);
    // Nothing is proven yet, so the next block has nothing to carry.
    let empty = left.produce_block(producer()).expect("block");
    assert!(empty.claim_frame.is_none() && empty.transactions.is_empty());
    right.validate_and_add_block(empty).expect("valid");

    let frames = left.aggregation_tick();
    assert_eq!(frames.len(), 1);
    let frame = decode_gossip_frame(&frames[0]).expect("frame");
    assert_eq!(frame.claims.len(), 1);
    assert_eq!(frame.segments[0].aggregator, aggregator());

    let block = left.produce_block(producer()).expect("block");
    assert_eq!(block.claim_frame.as_ref(), Some(&frame));
    assert_eq!(block.transactions.len(), 1);
    let carried = &block.transactions[0];
    assert_eq!(carried.hash, tx.hash);
    assert_eq!(carried.signature, tx.signature);

    // A node that never saw the object accepts the block and ends in the
    // same state.
    right.validate_and_add_block(block).expect("valid");
    assert_eq!(
        right.state.calculate_state_root(),
        left.state.calculate_state_root()
    );
    let fee = reference_fee(&on());
    assert_eq!(left.state.get_balance(&recipient()), AMOUNT);
    assert_eq!(left.state.get_nonce(&sender.address()), 1);
    assert_eq!(left.state.get_balance(&aggregator()), fee / 2);
    assert_eq!(
        left.state.get_balance(&producer()),
        fee - fee / 2 + (FEE - fee) - left.state.tokenomics.metabolic_burn(FEE - fee)
    );
    // The sender paid the amount and the fee, no more.
    assert_eq!(
        left.state.get_balance(&sender.address()),
        10_000_000 - AMOUNT - FEE
    );

    // The frame is spent: a later tick has nothing to publish and the next
    // block carries no frame.
    assert!(left.aggregation_tick().is_empty());
    let after = left.produce_block(producer()).expect("block");
    assert!(after.claim_frame.is_none() && after.transactions.is_empty());
}

#[test]
fn an_object_from_a_peer_is_taken_once_and_a_bad_one_blames_the_peer() {
    let mut sender = wallet(1);
    let mut node = node(&[sender.address()], [0xA6; 32]);
    let (tx, envelope) = with_reference(&mut sender, 0, FEE, 0);
    let bytes = envelope.encode();

    // A forged object: the pool verifies the object itself.
    let mut forged = envelope.clone();
    let middle = forged.payload.len() / 2;
    forged.payload[middle] ^= 0x01;
    let refusal = node
        .receive_object(&forged.encode(), tx.clone())
        .unwrap_err();
    assert_eq!(
        refusal,
        ObjectRefusal::Pool(Rejection::Object(ObjectError::Invalid))
    );
    assert!(refusal.blames_peer());

    // The object of one transaction with another transaction.
    let other = signed(&mut sender, 0, FEE + 1, tx.claim_refs.clone());
    let refusal = node.receive_object(&bytes, other).unwrap_err();
    assert_eq!(refusal, ObjectRefusal::NotTheClaimedForm);
    assert!(refusal.blames_peer());

    // A transaction that refers to no claim has no object to come with.
    let plain = signed(&mut sender, 0, FEE, Vec::new());
    let mut plain_envelope = envelope.clone();
    plain_envelope.tx_hash = plain.signing_hash();
    let refusal = node
        .receive_object(&plain_envelope.encode(), plain)
        .unwrap_err();
    assert_eq!(refusal, ObjectRefusal::NotTheClaimedForm);

    // A transaction whose signature does not verify.
    let mut unsigned = tx.clone();
    if let Some(signature) = unsigned.signature.as_mut() {
        signature[0] ^= 0x01;
    }
    let refusal = node.receive_object(&bytes, unsigned).unwrap_err();
    assert_eq!(refusal, ObjectRefusal::BadWitness);
    assert!(refusal.blames_peer());

    // Bytes that are no envelope.
    let refusal = node
        .receive_object(&bytes[..bytes.len() - 1], tx.clone())
        .unwrap_err();
    assert!(matches!(refusal, ObjectRefusal::Malformed(_)));
    assert!(refusal.blames_peer());

    // A transaction that cannot run here is refused before its object is
    // checked, and the peer may simply be ahead: no blame.
    let ahead = with_reference(&mut sender, 7, FEE, 1);
    let refusal = submit(&mut node, &ahead).unwrap_err();
    assert!(matches!(refusal, ObjectRefusal::Transaction(_)));
    assert!(!refusal.blames_peer());

    // None of the refusals left anything behind.
    assert!(node.aggregation_tick().is_empty());

    assert_eq!(node.receive_object(&bytes, tx.clone()), Ok(true));
    assert_eq!(node.receive_object(&bytes, tx.clone()), Ok(false));
    assert_eq!(node.aggregation_tick().len(), 1);

    // A node that runs no aggregator takes no object.
    let mut plain = chain(genesis(Some(on()), &[sender.address()]));
    let refusal = plain.receive_object(&bytes, tx).unwrap_err();
    assert_eq!(refusal, ObjectRefusal::NoAggregator);
    assert!(!refusal.blames_peer());
}

#[test]
fn a_transaction_that_refers_to_two_claims_waits_for_both_objects() {
    let mut sender = wallet(1);
    let mut node = node(&[sender.address()], [0xA6; 32]);
    let domain = claim_domain(CHAIN).expect("domain");
    let refs = vec![reference_digest(0, domain), reference_digest(1, domain)];
    let tx = signed(&mut sender, 0, 2 * FEE, refs);
    let first = reference_envelope(0, domain, tx.signing_hash());
    let second = reference_envelope(1, domain, tx.signing_hash());

    assert_eq!(node.receive_object(&first.encode(), tx.clone()), Ok(true));
    // One claim proven is not enough for a block.
    assert_eq!(node.aggregation_tick().len(), 1);
    let block = node.produce_block(producer()).expect("block");
    assert!(block.claim_frame.is_none() && block.transactions.is_empty());

    // The second object joins the held transaction.
    assert_eq!(node.receive_object(&second.encode(), tx.clone()), Ok(true));
    assert_eq!(node.receive_object(&second.encode(), tx.clone()), Ok(false));
    assert!(!node.aggregation_tick().is_empty());
    let block = node.produce_block(producer()).expect("block");
    let frame = block.claim_frame.as_ref().expect("a frame");
    assert_eq!(frame.claims.len(), 2);
    assert_eq!(block.transactions, vec![tx]);
}

#[test]
fn a_producer_carries_the_frame_of_another_aggregator() {
    let mut sender = wallet(1);
    let (mut prover, first) = node_with_seed(&[sender.address()], [0xA1; 32]);
    let mut builder = node(&[sender.address()], [0xB7; 32]);
    let pair = with_reference(&mut sender, 0, FEE, 0);

    // Both hear the object; only the first proves before the block.
    assert_eq!(submit(&mut prover, &pair), Ok(true));
    assert_eq!(submit(&mut builder, &pair), Ok(true));
    let frames = prover.aggregation_tick();
    assert_eq!(frames.len(), 1);

    // A frame that does not verify is refused; the real one is taken once.
    let mut broken = frames[0].clone();
    let last = broken.len() - 1;
    broken[last] ^= 0x01;
    assert!(builder.receive_frame(&broken).is_err());
    assert!(builder.receive_frame(&frames[0][..last]).is_err());

    // A frame for a held claim whose segment attestation is forged is refused.
    let mut bad_attestation = decode_gossip_frame(&frames[0]).expect("frame");
    bad_attestation.segments[0].attestation.signature[0] ^= 0x01;
    assert!(builder.receive_frame(&bad_attestation.encode()).is_err());

    assert_eq!(builder.receive_frame(&frames[0]), Ok(true));
    assert_eq!(builder.receive_frame(&frames[0]), Ok(false));

    // A frame for claims `builder` does NOT hold is ignored (`Ok(false)`)
    // without failing or spending verification.
    let mut other_sender = wallet(9);
    let mut orphan = node(&[other_sender.address()], [0xC1; 32]);
    let other = transfer(&mut other_sender, 0, 1, 1);
    assert_eq!(submit(&mut orphan, &other), Ok(true));
    let orphan_frames = orphan.aggregation_tick();
    assert_eq!(orphan_frames.len(), 1);
    assert_eq!(builder.receive_frame(&orphan_frames[0]), Ok(false));

    let block = builder.produce_block(producer()).expect("block");
    let frame = block.claim_frame.as_ref().expect("frame");
    assert_eq!(frame.segments.len(), 1);
    assert_eq!(frame.segments[0].aggregator, first);
    prover.validate_and_add_block(block).expect("valid");
    // The aggregator that proved is paid, wherever the block was built.
    assert_eq!(prover.state.get_balance(&first), reference_fee(&on()) / 2);
    assert_eq!(
        prover.state.calculate_state_root(),
        builder.state.calculate_state_root()
    );
    // The prover saw its frame go into a block: nothing is left to publish
    // or to carry.
    assert!(prover.aggregation_tick().is_empty());
    let after = prover.produce_block(first).expect("block");
    assert!(after.claim_frame.is_none());
}

#[test]
fn transactions_of_one_sender_wait_in_nonce_order_and_a_held_nonce_is_refused() {
    let mut sender = wallet(1);
    let mut other = wallet(2);
    let mut node = node(&[sender.address(), other.address()], [0xA6; 32]);

    assert_eq!(submit(&mut node, &transfer(&mut sender, 0, 5, 0)), Ok(true));
    // The second one is checked behind the first: nonce 1, on what the
    // first leaves.
    assert_eq!(submit(&mut node, &transfer(&mut sender, 1, 6, 1)), Ok(true));
    assert_eq!(submit(&mut node, &transfer(&mut other, 0, 7, 2)), Ok(true));
    // Another transaction for a nonce that is taken.
    let refusal = submit(&mut node, &transfer(&mut sender, 1, 8, 3)).unwrap_err();
    assert!(
        matches!(&refusal, ObjectRefusal::NonceHeld)
            || matches!(&refusal, ObjectRefusal::Transaction(e) if e.contains("Invalid nonce")),
        "{refusal}"
    );
    // A gap.
    assert!(submit(&mut node, &transfer(&mut sender, 3, 9, 4)).is_err());
    // More than the pending ones leave.
    assert!(submit(&mut node, &transfer(&mut sender, 2, 10_000_000, 5)).is_err());

    assert_eq!(node.aggregation_tick().len(), 1);
    let block = node.produce_block(producer()).expect("block");
    assert_eq!(block.claim_frame.as_ref().map(|f| f.claims.len()), Some(3));
    let order: Vec<(Address, u64)> = block
        .transactions
        .iter()
        .map(|tx| (tx.from, tx.nonce))
        .collect();
    let at = |address: Address, nonce: u64| {
        order
            .iter()
            .position(|entry| *entry == (address, nonce))
            .expect("in the block")
    };
    assert!(at(sender.address(), 0) < at(sender.address(), 1));
    assert_eq!(order.len(), 3);
    assert_eq!(node.state.get_balance(&recipient()), 18);
    assert_eq!(node.state.get_nonce(&sender.address()), 2);
}

#[test]
fn a_transaction_that_can_no_longer_run_is_dropped_and_the_chain_goes_on() {
    let mut sender = wallet(1);
    let mut other = wallet(2);
    let funded = [sender.address(), other.address()];
    let mut node = node(&funded, [0xA6; 32]);
    let mut rival = self::node(&funded, [0xA2; 32]);

    // Signed in the order the device counts: the rival's nonce 0 comes
    // between the two the node holds.
    let first = transfer(&mut sender, 0, 5, 0);
    // The sender spends nearly everything through another node, with the
    // same nonce 0, and keeps one fee and three units.
    let drained = 10_000_000 - FEE - (FEE + 3);
    let drain = transfer(&mut sender, 0, drained, 1);
    let second = transfer(&mut sender, 1, 6, 2);
    let retry = transfer(&mut sender, 1, 2, 3);

    // Two ticks, so the two transactions of the sender sit in two frames.
    assert_eq!(submit(&mut node, &first), Ok(true));
    assert_eq!(node.aggregation_tick().len(), 1);
    assert_eq!(submit(&mut node, &second), Ok(true));
    assert!(!node.aggregation_tick().is_empty());

    // The rival's block arrives first.
    assert_eq!(submit(&mut rival, &drain), Ok(true));
    assert_eq!(rival.aggregation_tick().len(), 1);
    let block = rival.produce_block(producer()).expect("block");
    assert!(block.claim_frame.is_some());
    node.validate_and_add_block(block).expect("valid");

    // Nonce 0 is behind the state and went with the block. Nonce 1 is next
    // in line and its frame is whole, but the sender cannot pay for it any
    // more: the producer drops it instead of building a block nobody
    // accepts, and builds the block without a frame.
    let plain = node.produce_block(producer()).expect("block");
    assert!(plain.claim_frame.is_none() && plain.transactions.is_empty());
    rival.validate_and_add_block(plain).expect("valid");

    // The dropped transaction no longer holds its nonce: one the sender can
    // still pay for takes it, and a frame over the new objects goes in as
    // before.
    assert_eq!(submit(&mut node, &retry), Ok(true));
    assert_eq!(submit(&mut node, &transfer(&mut other, 0, 7, 4)), Ok(true));
    assert!(!node.aggregation_tick().is_empty());
    let block = node.produce_block(producer()).expect("block");
    assert_eq!(block.claim_frame.as_ref().map(|f| f.claims.len()), Some(2));
    assert_eq!(block.transactions.len(), 2);
    rival.validate_and_add_block(block).expect("valid");
    assert_eq!(rival.state.get_nonce(&sender.address()), 2);
}

#[test]
fn dropped_transaction_clears_stale_claim_and_allows_resubmission() {
    let mut sender = wallet(1);
    let mut funder = wallet(2);
    let funded = [sender.address(), funder.address()];
    let mut node = node(&funded, [0xA6; 32]);
    let mut rival = self::node(&funded, [0xA2; 32]);

    let nonce_0 = transfer(&mut sender, 0, 5, 0);
    // `rival` commits a different nonce 0 that drains `sender` below `FEE + 6`.
    let drained = 10_000_000 - FEE - (FEE + 3);
    let drain = transfer(&mut sender, 0, drained, 1);
    let original_nonce_1 = transfer(&mut sender, 1, 6, 2);

    // Prove nonce 0 and nonce 1 on `node`.
    assert_eq!(submit(&mut node, &nonce_0), Ok(true));
    assert_eq!(node.aggregation_tick().len(), 1);
    assert_eq!(submit(&mut node, &original_nonce_1), Ok(true));
    assert!(!node.aggregation_tick().is_empty());

    assert_eq!(submit(&mut rival, &drain), Ok(true));
    assert_eq!(rival.aggregation_tick().len(), 1);
    let drain_block = rival.produce_block(producer()).expect("drain block");
    node.validate_and_add_block(drain_block)
        .expect("node accepts drain block");

    // `node` cannot run `original_nonce_1` now and drops it along with its
    // proven claim and zombie frame.
    let plain = node.produce_block(producer()).expect("empty block");
    assert!(plain.claim_frame.is_none() && plain.transactions.is_empty());

    // Top up `sender` from `funder` so `original_nonce_1` is affordable again.
    let mut top_up = Transaction::new_with_fee(
        funder.address(),
        sender.address(),
        1_000,
        FEE,
        0,
        Vec::new(),
    );
    top_up.chain_id = CHAIN;
    funder.sign(&mut top_up);
    node.add_transaction(top_up).expect("top up");
    let fund_block = node.produce_block(producer()).expect("fund block");
    assert_eq!(fund_block.transactions.len(), 1);

    // Resubmitting the exact same signed `original_nonce_1` must not remain
    // trapped behind stale `claims`/`seen` state from the dropped run; it must
    // re-enter, prove into a fresh frame, and execute in a block.
    assert_eq!(submit(&mut node, &original_nonce_1), Ok(true));
    let frames = node.aggregation_tick();
    assert_eq!(frames.len(), 1);
    let block = node.produce_block(producer()).expect("final block");
    assert_eq!(block.transactions.len(), 1);
    assert_eq!(node.state.get_nonce(&sender.address()), 2);
}

#[test]
fn objects_and_frames_cross_the_wire_and_the_message_layer_bounds_them() {
    let mut sender = wallet(1);
    let mut node = node(&[sender.address()], [0xA6; 32]);
    let (tx, envelope) = with_reference(&mut sender, 0, FEE, 0);

    let message = NetworkMessage::AggObject {
        envelope: envelope.encode(),
        transaction: tx.clone(),
    };
    let bytes = message.to_bytes();
    // The object is the heavy part and travels once.
    assert!(bytes.len() > envelope.payload.len());
    assert!(envelope.encode().len() <= MAX_AGG_OBJECT_BYTES);
    match NetworkMessage::from_bytes(&bytes).expect("decodes") {
        NetworkMessage::AggObject {
            envelope: got,
            transaction,
        } => {
            assert_eq!(got, envelope.encode());
            assert_eq!(transaction, tx);
            assert_eq!(node.receive_object(&got, transaction), Ok(true));
        }
        other => panic!("not an object: {other:?}"),
    }

    let frames = node.aggregation_tick();
    let bytes = NetworkMessage::AggFrame(frames[0].clone()).to_bytes();
    match NetworkMessage::from_bytes(&bytes).expect("decodes") {
        NetworkMessage::AggFrame(got) => assert_eq!(got, frames[0]),
        other => panic!("not a frame: {other:?}"),
    }

    // The message layer refuses an envelope over the limit, an empty one
    // and an empty frame before anything else looks at them.
    let oversized = NetworkMessage::AggObject {
        envelope: vec![0; MAX_AGG_OBJECT_BYTES + 1],
        transaction: tx.clone(),
    };
    assert!(NetworkMessage::from_bytes(&oversized.to_bytes()).is_err());
    let empty = NetworkMessage::AggObject {
        envelope: Vec::new(),
        transaction: tx,
    };
    assert!(NetworkMessage::from_bytes(&empty.to_bytes()).is_err());
    assert!(NetworkMessage::from_bytes(&NetworkMessage::AggFrame(Vec::new()).to_bytes()).is_err());
}

#[test]
fn frames_stay_within_the_proof_limit_and_every_transaction_gets_its_block() {
    let mut senders: Vec<Wallet> = (1..=5).map(wallet).collect();
    let addresses: Vec<Address> = senders.iter().map(Wallet::address).collect();
    let pairs: Vec<(Transaction, Envelope)> = senders
        .iter_mut()
        .zip(0u16..)
        .map(|(sender, n)| with_reference(sender, 0, FEE, n))
        .collect();
    // Room for the proof of the two largest objects, not three: the proof
    // header, and per object its length and its encoding.
    let mut sizes: Vec<usize> = pairs.iter().map(|(_, e)| 4 + e.encode().len()).collect();
    sizes.sort_unstable();
    let tight = crate::aggregation::params::AggParams {
        max_proof_bytes: 12 + sizes[4] + sizes[3],
        ..on()
    };
    let mut left = chain(genesis(Some(tight), &addresses));
    let mut right = chain(genesis(Some(tight), &addresses));
    assert!(left.enable_aggregator(aggregator_key()).is_some());
    for pair in &pairs {
        assert_eq!(submit(&mut left, pair), Ok(true));
    }

    // The chain never stops: every round yields a block the other node
    // accepts, and after a few rounds every transaction is in one.
    let mut carried = 0;
    for _ in 0..6 {
        left.aggregation_tick();
        let block = left.produce_block(producer()).expect("a block every round");
        if let Some(frame) = block.claim_frame.as_ref() {
            assert!(frame.proof.len() <= tight.max_proof_bytes);
        }
        carried += block.transactions.len();
        right.validate_and_add_block(block).expect("valid");
    }
    assert_eq!(carried, 5);
    assert_eq!(left.state.get_balance(&recipient()), 5 * AMOUNT);
}

#[test]
fn the_frame_counts_toward_the_block_size() {
    use crate::crypto::primitives::KeyPair;
    // Eight objects: well inside one proof, so the tick builds one frame
    // over all of them, and small enough that the frame and its eight
    // transactions leave room for some of the mempool.
    let mut senders: Vec<Wallet> = (1..=8).map(wallet).collect();
    let pairs: Vec<(Transaction, Envelope)> = senders
        .iter_mut()
        .zip(0u16..)
        .map(|(sender, n)| with_reference(sender, 0, FEE, n))
        .collect();
    let largest = pairs
        .iter()
        .map(|(_, e)| 4 + e.encode().len())
        .max()
        .expect("objects");
    let fit = (on().max_proof_bytes - 12) / (largest + 64);
    assert!(fit >= pairs.len(), "one proof holds every object");
    let classical = KeyPair::generate().expect("key");
    let payer = Address::from(classical.public_key_bytes());
    let mut addresses: Vec<Address> = senders.iter().map(Wallet::address).collect();
    addresses.push(payer);
    let mut left = chain(genesis(Some(on()), &addresses));
    let mut right = chain(genesis(Some(on()), &addresses));
    assert!(left.enable_aggregator(aggregator_key()).is_some());
    for pair in &pairs {
        assert_eq!(submit(&mut left, pair), Ok(true));
    }
    assert_eq!(left.aggregation_tick().len(), 1);
    // Eight transactions of about 120 kB of JSON each wait in the mempool:
    // with the frame they are more than a block holds.
    for nonce in 0..8u64 {
        let mut tx =
            Transaction::new_with_fee(payer, recipient(), 1, 1_000_000, nonce, vec![0u8; 60_000]);
        tx.chain_id = CHAIN;
        tx.sign(&classical);
        left.mempool.add_transaction(tx).expect("pool");
    }

    let block = left.produce_block(producer()).expect("block");
    let frame = block.claim_frame.as_ref().expect("the frame is carried");
    assert_eq!(frame.claims.len(), pairs.len());
    assert!(frame.proof.len() <= on().max_proof_bytes);
    let size = serde_json::to_vec(&block).expect("json").len();
    assert!(
        size <= crate::consensus::MAX_BLOCK_SIZE,
        "the block is {size} bytes"
    );
    // The frame took its share; some of the mempool waits for the next
    // block, and what went in is valid everywhere.
    // Seven of them fit a block that carries no frame; with the frame one
    // or more wait for the next block.
    let inline = block.transactions.len() - pairs.len();
    assert!((1..7).contains(&inline), "{inline} mempool transactions");
    right.validate_and_add_block(block).expect("valid");
}

#[test]
fn a_proof_limit_no_block_could_carry_is_refused_at_genesis() {
    use crate::aggregation::chain::validate_params;
    let third = crate::consensus::MAX_BLOCK_SIZE / 3;
    let fits = crate::aggregation::params::AggParams {
        max_proof_bytes: third,
        ..on()
    };
    assert_eq!(validate_params(&fits, CHAIN), Ok(()));
    let over = crate::aggregation::params::AggParams {
        max_proof_bytes: third + 1,
        ..on()
    };
    assert!(validate_params(&over, CHAIN)
        .unwrap_err()
        .contains("max_proof_bytes"));
    // While the layer is off the limit binds nothing.
    let off = crate::aggregation::params::AggParams {
        max_proof_bytes: third + 1,
        ..crate::aggregation::params::AggParams::default()
    };
    assert_eq!(validate_params(&off, CHAIN), Ok(()));
}

#[test]
fn a_block_whose_transactions_use_claims_passes_the_wire_scan_of_gossip() {
    use crate::core::block::Block;
    // Gossip reads a message through `from_bytes_validated`, whose scan
    // lets a transaction carry one typed payload and every field once. A
    // transaction with claim references has to get through it, inside an
    // object and inside a block.
    let mut sender = wallet(1);
    let tx = signed(&mut sender, 0, FEE, vec![[1; 32], [2; 32], [3; 32]]);
    let envelope = reference_envelope(0, CHAIN as u32, tx.signing_hash());
    assert_eq!(tx.claim_refs.len(), 3);

    let object = NetworkMessage::AggObject {
        envelope: envelope.encode(),
        transaction: tx.clone(),
    };
    match NetworkMessage::from_bytes_validated(&object.to_bytes()).expect("object") {
        NetworkMessage::AggObject { transaction, .. } => assert_eq!(transaction, tx),
        other => panic!("not an object: {other:?}"),
    }

    let mut block = Block::new_with_chain_id(1, "00".repeat(32), vec![tx.clone()], CHAIN);
    block.frame_hash = Some([7; 32]);
    block.hash = block.calculate_hash();
    match NetworkMessage::from_bytes_validated(&NetworkMessage::Block(Box::new(block)).to_bytes())
        .expect("block")
    {
        NetworkMessage::Block(got) => {
            assert_eq!(got.transactions, vec![tx.clone()]);
            assert_eq!(got.frame_hash, Some([7; 32]));
        }
        other => panic!("not a block: {other:?}"),
    }

    // The scan reaches the transaction inside an object: one over the
    // transaction size limit is refused there, as it is on `transactions`.
    let mut heavy = tx;
    heavy.data = vec![0; crate::network::protocol::MAX_TX_SIZE + 1];
    let object = NetworkMessage::AggObject {
        envelope: envelope.encode(),
        transaction: heavy,
    };
    assert!(matches!(
        NetworkMessage::from_bytes_validated(&object.to_bytes()),
        Err(crate::network::protocol::MessageError::TooLarge(_))
    ));
}
