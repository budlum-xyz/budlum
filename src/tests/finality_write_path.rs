//! The finality write path, end to end: state, block, global header,
//! certificate, value gate.
//!
//! The certificate's unit tests prove `compose` and the gate's prove the
//! gate. Neither proves that a block produced by the real transition commits
//! a `finality_certificate_root` that names the certificate the value gate
//! reads, nor that a tampered copy of that certificate is refused. This walks
//! the path with no hand-built certificate.

use crate::chain::blockchain::Blockchain;
use crate::consensus::pow::PoWEngine;
use crate::consensus::universal_finality::FinalityBinds;
use crate::core::address::Address;
use crate::domain::plugin::default_domain;
use crate::domain::types::{ConsensusKind, POW_HEADER_CHAIN_ADAPTER};
use crate::settlement::finality_gate::{check_certificate_value_gate, ValueGate, ValueGateRefusal};
use std::sync::Arc;

const CHAIN_ID: u64 = 45262;

#[test]
fn a_produced_checkpoint_commits_the_certificate_the_value_gate_reads() {
    let mut node = Blockchain::new(Arc::new(PoWEngine::new(0)), None, CHAIN_ID, None);
    for id in [2u32, 5] {
        node.register_consensus_domain(default_domain(
            id,
            ConsensusKind::PoW,
            CHAIN_ID + u64::from(id),
            POW_HEADER_CHAIN_ADAPTER,
            6,
        ))
        .expect("domain registers");
    }

    // Run the real transition past one finality checkpoint.
    let interval = crate::core::chain_config::finality_checkpoint_interval_for_chain_id(CHAIN_ID);
    let mut checkpoint = None;
    for _ in 0..interval.saturating_add(1) {
        let block = node
            .produce_block(Address::from([0x11; 32]))
            .expect("a block is produced");
        if crate::chain::finality::is_checkpoint_height_for_chain(block.index, CHAIN_ID) {
            checkpoint = Some(block.index);
        }
    }
    let checkpoint = checkpoint.expect("a checkpoint block was produced");
    let header = node
        .state
        .settlement
        .global_headers
        .latest()
        .expect("the checkpoint built a global header")
        .clone();

    // The header commits exactly the certificate the state derives for that
    // checkpoint, and that certificate re-derives from its own rows.
    let cert = node
        .state
        .settlement
        .universal_finality_certificate(checkpoint)
        .expect("registered domains yield a certificate");
    assert_eq!(
        header.finality_certificate_root,
        Some(cert.certificate_digest)
    );
    assert_eq!(cert.verify_integrity(), Ok(()));
    let sentry = node.state.bridge_state.consensus_sentry.clone();

    // The untouched certificate is not refused for its seal.
    let intact = check_certificate_value_gate(
        &cert,
        &sentry,
        ValueGate::BridgeMint,
        2,
        None,
        FinalityBinds::NONE,
    );
    assert_ne!(intact, Err(ValueGateRefusal::CertificateNotDerived));

    // Every tamper of the committed certificate is refused at every door,
    // before any verdict is read.
    let mut edited_count = cert.clone();
    edited_count.pending_count = edited_count.pending_count.saturating_add(1);
    let mut edited_digest = cert.clone();
    edited_digest.certificate_digest = [0xAA; 32];
    let mut edited_root = cert.clone();
    edited_root.pending_root = [0xCC; 32];
    let mut edited_row = cert.clone();
    if let Some(row) = edited_row.pending.first_mut() {
        row.state_root = [0xBB; 32];
    }
    for (label, forged) in [
        ("count", edited_count),
        ("digest", edited_digest),
        ("bucket root", edited_root),
        ("row", edited_row),
    ] {
        assert_ne!(forged, cert, "{label} tamper must change the certificate");
        for gate in [
            ValueGate::BridgeMint,
            ValueGate::BridgeUnlock,
            ValueGate::RelayerIntentSettle,
            ValueGate::AppBindingClaim,
            ValueGate::ObjectLayerArrive,
            ValueGate::UniversalPayment,
        ] {
            assert_eq!(
                check_certificate_value_gate(
                    &forged,
                    &sentry,
                    gate,
                    2,
                    Some(5),
                    FinalityBinds::NONE
                ),
                Err(ValueGateRefusal::CertificateNotDerived),
                "{label} tamper passed {gate:?}"
            );
        }
    }
}
