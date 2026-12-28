//! Launch boundaries for features that are not yet admitted on testnet.

use crate::ai::types::{AiExecutionProof, AiModelId, AiRequestId};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::{app_binding_enabled_for_chain_id, Network};
use crate::core::transaction::{Transaction, TransactionType};
use crate::execution::executor::{check_transaction_features, Executor};
use crate::privacy::PrivateTransferSubmit;

fn refused_without_mutation(kind: TransactionType) {
    closed_without_mutation(kind, "privacy_testnet_closed");
}

fn closed_without_mutation(kind: TransactionType, code: &str) {
    let from = Address::from([21; 32]);
    let mut state = AccountState::new();
    state.add_balance(&from, 1_000);
    let before = state.calculate_state_root();
    let chain = Network::Testnet.chain_id().value();
    let admission = check_transaction_features(chain, &kind).expect_err("admission must close");
    assert_eq!(admission.code(), code);
    let tx = Transaction::new_with_chain_id(from, Address::zero(), 0, 1, 0, vec![], chain, kind);
    let error =
        Executor::apply_transaction_checked(&mut state, &tx).expect_err("execution must close");
    assert_eq!(error.code(), code);
    assert_eq!(state.calculate_state_root(), before);
}

#[test]
fn private_transfer_is_closed_on_testnet() {
    refused_without_mutation(TransactionType::PrivateTransferSubmit(Box::new(
        PrivateTransferSubmit {
            spent_commitments: vec![],
            nullifiers: vec![],
            output_commitments: vec![],
            nullifier_proofs: vec![],
            authorization_sig: vec![],
            public_digest: [0; 32],
            proof_bundle: None,
        },
    )));
}

#[test]
fn note_registry_is_closed_on_testnet() {
    refused_without_mutation(TransactionType::PrivacyNoteInsert(
        budlum_note_packing::hash_from_field(42),
    ));
}

/// A relay request costs its fee and nobody carries it out: a public network
/// refuses it before the fee is taken.
#[test]
fn relay_request_is_closed_on_testnet() {
    use crate::core::transaction::{ExternalChain, ExternalTransaction};
    let request = || {
        TransactionType::UniversalRelay(ExternalTransaction {
            chain: ExternalChain::Ethereum,
            target_address: "0x0000000000000000000000000000000000000001".into(),
            payload: vec![1],
            external_nonce: 0,
        })
    };
    closed_without_mutation(request(), "relay_request_closed");
    let mainnet = Network::Mainnet.chain_id().value();
    assert!(check_transaction_features(mainnet, &request()).is_err());
    let devnet = Network::Devnet.chain_id().value();
    assert!(check_transaction_features(devnet, &request()).is_ok());
}

#[test]
fn ai_execution_proof_is_closed_on_testnet() {
    let tx = TransactionType::AiAttachExecutionProof {
        request_id: AiRequestId::new([8; 32]),
        proof: AiExecutionProof {
            model_id: AiModelId::new([7; 32]),
            input_commitment: [1; 32],
            output_commitment: [2; 32],
            program_hash: [3; 32],
            proof_bytes: vec![0; 8],
            steps: 1,
            gas_used: 1,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        },
    };
    let error = check_transaction_features(Network::Testnet.chain_id().value(), &tx)
        .expect_err("unverified execution proofs must not enter testnet");
    assert_eq!(error.code(), "ai_layer_testnet_closed");
    assert!(check_transaction_features(Network::Devnet.chain_id().value(), &tx).is_ok());
}

#[test]
fn ai_layer_is_closed_on_testnet() {
    let tx = TransactionType::AiOperatorBond;
    let error = check_transaction_features(Network::Testnet.chain_id().value(), &tx)
        .expect_err("AI entry must be closed pending its prerequisites");
    assert_eq!(error.code(), "ai_layer_testnet_closed");
    assert!(check_transaction_features(Network::Devnet.chain_id().value(), &tx).is_ok());
}

#[test]
fn app_binding_is_closed_on_testnet() {
    assert!(!app_binding_enabled_for_chain_id(
        Network::Testnet.chain_id().value()
    ));
    assert!(app_binding_enabled_for_chain_id(
        Network::Devnet.chain_id().value()
    ));
    assert!(!app_binding_enabled_for_chain_id(
        Network::Mainnet.chain_id().value()
    ));
}

#[test]
fn optical_camera_is_closed_on_testnet() {
    use crate::bud::qr::layout::{render_png, OpticalLayout, RasterKind};
    use crate::bud::qr::optical::detect_plane_frames;
    // The camera path reads one symbol a plane through the detector and
    // nothing tiled; no rate is claimed until cameras are measured.
    let tiled = OpticalLayout {
        planes: 1,
        tiles_x: 2,
        tiles_y: 1,
        module_px: 1,
        qr_version: 5,
    };
    let png = render_png(&tiled, RasterKind::Dense, &[b"camera".to_vec()]).unwrap();
    assert!(detect_plane_frames(&png, 1).is_err());
    let doc = include_str!("../../docs/BUD.md");
    assert!(doc.contains("The camera path is closed until measured."));
    assert!(doc.contains("No rate is claimed for a layout no camera has read."));
}
