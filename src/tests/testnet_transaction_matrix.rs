//! The launch verdict of every transaction type on testnet.
//!
//! One test per `[[transaction]]` row of `.quality/testnet-feature-matrix.toml`,
//! named after the row. Each asserts what the network boundary does with that
//! door on the testnet chain id; a closed door must also be open on devnet, so
//! the refusal is the boundary and not the door. The matrix itself is read
//! back and compared, row by row, with the kinds and the boundary's verdicts.

use crate::core::chain_config::Network;
use crate::core::transaction_kind::TransactionKind;
use crate::execution::executor::check_kind_features;
use crate::registry::role::roles;

const MATRIX: &str = include_str!("../../.quality/testnet-feature-matrix.toml");

const PRIVACY_CLOSED: &str = "privacy_testnet_closed";
const AI_LAYER_CLOSED: &str = "ai_layer_testnet_closed";

fn testnet() -> u64 {
    Network::Testnet.chain_id().value()
}

fn devnet() -> u64 {
    Network::Devnet.chain_id().value()
}

fn admitted(kind: TransactionKind) {
    if let Err(error) = check_kind_features(testnet(), kind, None) {
        panic!(
            "{kind:?} must be admitted on testnet, refused with {}",
            error.code()
        );
    }
}

fn refused(kind: TransactionKind, code: &str) {
    let Err(error) = check_kind_features(testnet(), kind, None) else {
        panic!("{kind:?} must be refused on testnet");
    };
    assert_eq!(error.code(), code, "{kind:?} refused for the wrong reason");
    assert!(
        check_kind_features(devnet(), kind, None).is_ok(),
        "{kind:?} is refused on devnet too, so the refusal is not the network boundary"
    );
}

/// A role door is admitted for an ordinary role; an AI-layer role is the
/// `ai_layer` feature's verdict, refused on entry and admitted on exit.
fn role_door(kind: TransactionKind, ai_entry_refused: bool) {
    admitted(kind);
    for role in [roles::RELAYER, roles::PROVER, roles::STORAGE_OPERATOR] {
        assert!(check_kind_features(testnet(), kind, Some(role.value())).is_ok());
    }
    for role in [roles::AI_VERIFIER, roles::AI_OPERATOR] {
        let verdict = check_kind_features(testnet(), kind, Some(role.value()));
        if ai_entry_refused {
            assert_eq!(
                verdict.map_err(|error| error.code().to_string()),
                Err(AI_LAYER_CLOSED.to_string())
            );
        } else {
            assert!(verdict.is_ok(), "{kind:?} is an exit and must stay open");
        }
    }
}

#[test]
fn tx_transfer_is_open_on_testnet() {
    admitted(TransactionKind::Transfer);
}

#[test]
fn tx_stake_is_open_on_testnet() {
    admitted(TransactionKind::Stake);
}

#[test]
fn tx_unstake_is_open_on_testnet() {
    admitted(TransactionKind::Unstake);
}

#[test]
fn tx_delegate_is_open_on_testnet() {
    admitted(TransactionKind::Delegate);
}

#[test]
fn tx_undelegate_is_open_on_testnet() {
    admitted(TransactionKind::Undelegate);
}

#[test]
fn tx_withdraw_delegation_is_open_on_testnet() {
    admitted(TransactionKind::WithdrawDelegation);
}

#[test]
fn tx_set_validator_commission_is_open_on_testnet() {
    admitted(TransactionKind::SetValidatorCommission);
}

#[test]
fn tx_vote_is_open_on_testnet() {
    admitted(TransactionKind::Vote);
}

#[test]
fn tx_contract_call_is_open_on_testnet() {
    admitted(TransactionKind::ContractCall);
}

#[test]
fn tx_bns_create_offer_is_open_on_testnet() {
    admitted(TransactionKind::BnsCreateOffer);
}

#[test]
fn tx_bns_cancel_offer_is_open_on_testnet() {
    admitted(TransactionKind::BnsCancelOffer);
}

#[test]
fn tx_bns_buy_name_is_open_on_testnet() {
    admitted(TransactionKind::BnsBuyName);
}

#[test]
fn tx_bns_set_address_is_open_on_testnet() {
    admitted(TransactionKind::BnsSetAddress);
}

#[test]
fn tx_bns_set_primary_is_open_on_testnet() {
    admitted(TransactionKind::BnsSetPrimary);
}

#[test]
fn tx_bns_set_records_is_open_on_testnet() {
    admitted(TransactionKind::BnsSetRecords);
}

#[test]
fn tx_bns_set_content_is_open_on_testnet() {
    admitted(TransactionKind::BnsSetContent);
}

#[test]
fn tx_bns_register_subdomain_is_open_on_testnet() {
    admitted(TransactionKind::BnsRegisterSubdomain);
}

#[test]
fn tx_bns_remove_subdomain_is_open_on_testnet() {
    admitted(TransactionKind::BnsRemoveSubdomain);
}

#[test]
fn tx_bns_set_subdomain_content_is_open_on_testnet() {
    admitted(TransactionKind::BnsSetSubdomainContent);
}

#[test]
fn tx_bns_set_storage_is_open_on_testnet() {
    admitted(TransactionKind::BnsSetStorage);
}

#[test]
fn tx_nft_mint_is_open_on_testnet() {
    admitted(TransactionKind::NftMint);
}

#[test]
fn tx_nft_transfer_is_open_on_testnet() {
    admitted(TransactionKind::NftTransfer);
}

#[test]
fn tx_nft_burn_is_open_on_testnet() {
    admitted(TransactionKind::NftBurn);
}

#[test]
fn tx_nft_boost_is_open_on_testnet() {
    admitted(TransactionKind::NftBoost);
}

#[test]
fn tx_nft_update_light_is_open_on_testnet() {
    admitted(TransactionKind::NftUpdateLight);
}

#[test]
fn tx_nft_tag_is_open_on_testnet() {
    admitted(TransactionKind::NftTag);
}

#[test]
fn tx_universal_relay_is_open_on_testnet() {
    admitted(TransactionKind::UniversalRelay);
}

#[test]
fn tx_relayer_result_is_open_on_testnet() {
    admitted(TransactionKind::RelayerResult);
}

#[test]
fn tx_ai_offer_data_is_open_on_testnet() {
    admitted(TransactionKind::AiOfferData);
}

#[test]
fn tx_ai_purchase_data_is_open_on_testnet() {
    admitted(TransactionKind::AiPurchaseData);
}

#[test]
fn tx_app_registry_register_app_is_open_on_testnet() {
    admitted(TransactionKind::AppRegistryRegisterApp);
}

#[test]
fn tx_app_registry_attest_app_is_open_on_testnet() {
    admitted(TransactionKind::AppRegistryAttestApp);
}

#[test]
fn tx_ai_model_register_is_closed_on_testnet() {
    refused(TransactionKind::AiModelRegister, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_inference_request_is_closed_on_testnet() {
    refused(TransactionKind::AiInferenceRequest, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_inference_result_is_closed_on_testnet() {
    refused(TransactionKind::AiInferenceResult, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_fee_reclaim_is_open_on_testnet() {
    admitted(TransactionKind::AiFeeReclaim);
}

#[test]
fn tx_ai_model_deactivate_is_closed_on_testnet() {
    refused(TransactionKind::AiModelDeactivate, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_model_reactivate_is_closed_on_testnet() {
    refused(TransactionKind::AiModelReactivate, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_request_cancel_is_open_on_testnet() {
    admitted(TransactionKind::AiRequestCancel);
}

#[test]
fn tx_data_market_register_data_asset_is_open_on_testnet() {
    admitted(TransactionKind::DataMarketRegisterDataAsset);
}

#[test]
fn tx_data_market_authorize_sale_is_open_on_testnet() {
    admitted(TransactionKind::DataMarketAuthorizeSale);
}

#[test]
fn tx_data_market_grant_access_is_open_on_testnet() {
    admitted(TransactionKind::DataMarketGrantAccess);
}

#[test]
fn tx_data_market_revoke_grant_is_open_on_testnet() {
    admitted(TransactionKind::DataMarketRevokeGrant);
}

#[test]
fn tx_data_market_revoke_data_asset_is_open_on_testnet() {
    admitted(TransactionKind::DataMarketRevokeDataAsset);
}

#[test]
fn tx_ai_dispute_slash_is_open_on_testnet() {
    admitted(TransactionKind::AiDisputeSlash);
}

#[test]
fn tx_ai_agent_payment_is_closed_on_testnet() {
    refused(TransactionKind::AiAgentPayment, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_agent_payment_release_is_open_on_testnet() {
    admitted(TransactionKind::AiAgentPaymentRelease);
}

#[test]
fn tx_ai_agent_payment_reclaim_is_open_on_testnet() {
    admitted(TransactionKind::AiAgentPaymentReclaim);
}

#[test]
fn tx_private_transfer_submit_is_closed_on_testnet() {
    refused(TransactionKind::PrivateTransferSubmit, PRIVACY_CLOSED);
}

#[test]
fn tx_privacy_note_insert_is_closed_on_testnet() {
    refused(TransactionKind::PrivacyNoteInsert, PRIVACY_CLOSED);
}

#[test]
fn tx_ai_attach_execution_proof_is_closed_on_testnet() {
    refused(TransactionKind::AiAttachExecutionProof, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_operator_bond_is_closed_on_testnet() {
    refused(TransactionKind::AiOperatorBond, AI_LAYER_CLOSED);
}

#[test]
fn tx_ai_operator_unbond_is_open_on_testnet() {
    admitted(TransactionKind::AiOperatorUnbond);
}

#[test]
fn tx_ai_operator_withdraw_is_open_on_testnet() {
    admitted(TransactionKind::AiOperatorWithdraw);
}

#[test]
fn tx_register_consensus_keys_is_open_on_testnet() {
    admitted(TransactionKind::RegisterConsensusKeys);
}

#[test]
fn tx_state_update_is_open_on_testnet() {
    admitted(TransactionKind::StateUpdate);
}

#[test]
fn tx_identity_is_open_on_testnet() {
    admitted(TransactionKind::Identity);
}

#[test]
fn tx_nft_folders_is_open_on_testnet() {
    admitted(TransactionKind::NftFolders);
}

#[test]
fn tx_storage_is_open_on_testnet() {
    admitted(TransactionKind::Storage);
}

#[test]
fn tx_poa_onboarding_is_open_on_testnet() {
    admitted(TransactionKind::PoaOnboarding);
}

#[test]
fn tx_role_bond_is_open_on_testnet() {
    role_door(TransactionKind::RoleBond, true);
}

#[test]
fn tx_relay_cross_domain_message_is_open_on_testnet() {
    admitted(TransactionKind::RelayCrossDomainMessage);
}

#[test]
fn tx_role_unbond_is_open_on_testnet() {
    role_door(TransactionKind::RoleUnbond, false);
}

#[test]
fn tx_role_withdraw_is_open_on_testnet() {
    role_door(TransactionKind::RoleWithdraw, false);
}

#[test]
fn tx_external_domain_is_open_on_testnet() {
    admitted(TransactionKind::ExternalDomain);
}

#[test]
fn tx_settlement_is_open_on_testnet() {
    admitted(TransactionKind::Settlement);
}

#[test]
fn tx_bridge_is_open_on_testnet() {
    admitted(TransactionKind::Bridge);
}

#[test]
fn tx_bns_renew_is_open_on_testnet() {
    admitted(TransactionKind::BnsRenew);
}

#[test]
fn tx_bns_transfer_is_open_on_testnet() {
    admitted(TransactionKind::BnsTransfer);
}

#[test]
fn tx_canary_commit_is_open_on_testnet() {
    admitted(TransactionKind::CanaryCommit);
}

#[test]
fn tx_canary_reveal_is_open_on_testnet() {
    admitted(TransactionKind::CanaryReveal);
}

#[test]
fn tx_register_hash_chain_election_is_open_on_testnet() {
    admitted(TransactionKind::RegisterHashChainElection);
}

#[test]
fn tx_redelegate_is_open_on_testnet() {
    admitted(TransactionKind::Redelegate);
}

#[test]
fn tx_claim_rewards_is_open_on_testnet() {
    admitted(TransactionKind::ClaimRewards);
}

#[test]
fn tx_bridge_burn_is_open_on_testnet() {
    admitted(TransactionKind::BridgeBurn);
}

#[test]
fn tx_cross_domain_message_is_open_on_testnet() {
    admitted(TransactionKind::CrossDomainMessage);
}

#[test]
fn tx_validator_is_open_on_testnet() {
    admitted(TransactionKind::Validator);
}

#[test]
fn tx_storage_v3_is_open_on_testnet() {
    admitted(TransactionKind::StorageV3);
}

#[test]
fn tx_verify_stark_is_open_on_testnet() {
    admitted(TransactionKind::VerifyStark);
}

struct Row {
    variant: String,
    id: String,
    state: String,
    evidence: String,
}

fn rows() -> Vec<Row> {
    let parsed: toml::Value = toml::from_str(MATRIX).expect("the launch matrix parses");
    let rows = parsed
        .get("transaction")
        .and_then(toml::Value::as_array)
        .expect("the launch matrix carries `[[transaction]]` rows");
    let field = |row: &toml::Value, name: &str| -> String {
        row.get(name)
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("a transaction row has no string `{name}`"))
            .to_string()
    };
    rows.iter()
        .map(|row| Row {
            variant: field(row, "variant"),
            id: field(row, "id"),
            state: field(row, "state"),
            evidence: field(row, "evidence"),
        })
        .collect()
}

#[test]
fn every_transaction_kind_has_its_row_and_its_verdict() {
    let rows = rows();
    assert_eq!(rows.len(), TransactionKind::ALL.len(), "one row per kind");
    for (index, (kind, row)) in TransactionKind::ALL.iter().zip(&rows).enumerate() {
        assert_eq!(
            *kind as usize, index,
            "`TransactionKind::ALL` is in declaration order"
        );
        assert_eq!(
            row.variant,
            format!("{kind:?}"),
            "row {index} names another kind"
        );
        assert_eq!(row.id, kind.launch_row(), "row {index} has another id");
        let open = check_kind_features(testnet(), *kind, None).is_ok();
        let verdict = if open { "open" } else { "closed" };
        assert_eq!(
            row.state, verdict,
            "row `{}` disagrees with the network boundary",
            row.id
        );
        assert_eq!(row.evidence, format!("{}_is_{verdict}_on_testnet", row.id));
    }
}

#[test]
fn every_network_but_devnet_closes_the_same_doors_as_testnet() {
    let mainnet = Network::Mainnet.chain_id().value();
    for kind in TransactionKind::ALL {
        assert_eq!(
            check_kind_features(mainnet, kind, None).is_ok(),
            check_kind_features(testnet(), kind, None).is_ok(),
            "{kind:?} has a different verdict on mainnet and testnet"
        );
        assert!(
            check_kind_features(devnet(), kind, None).is_ok(),
            "{kind:?} is closed on devnet"
        );
    }
}
