use crate::consensus::pos::SlashingEvidence;
use crate::core::address::Address;
use crate::core::block::{Block, BlockHeader};
use crate::core::transaction::{Transaction, TransactionType};
use crate::network::bounded_bincode::decode_bounded_bincode;
use crate::network::protocol::NetworkMessage;

fn decode_optional_hash32(bytes: Vec<u8>, field: &str) -> Result<Option<[u8; 32]>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let actual_len = bytes.len();
    bytes
        .try_into()
        .map(Some)
        .map_err(|_| format!("Invalid {field} length: expected 32 bytes, got {actual_len}"))
}
const MAX_TRANSACTION_TYPE_PAYLOAD_BYTES: usize = crate::network::protocol::MAX_TX_SIZE;

/// Decode a hash that is always present: 32 bytes, or empty for zero.
fn decode_hash32_or_zero(bytes: Vec<u8>, field: &str) -> Result<[u8; 32], String> {
    Ok(decode_optional_hash32(bytes, field)?.unwrap_or([0u8; 32]))
}

/// The lock fields of a header or block, as they travel.
struct LockFieldsRef<'a> {
    proposal_commit: &'a [u8; 32],
    parent_lock_hash: &'a [u8; 32],
    ladder_index: u64,
    ladder_value: &'a [u8; 32],
    lane_flags: crate::consensus::ldf::lock::LaneFlags,
    hub_echo: &'a Option<[u8; 32]>,
    next_validator_set_hash: &'a Option<[u8; 32]>,
    next_lane_set_root: &'a Option<[u8; 32]>,
}

fn encode_lock_fields(f: LockFieldsRef<'_>) -> Option<pb::ProtoBlockLockFields> {
    Some(pb::ProtoBlockLockFields {
        proposal_commit: f.proposal_commit.to_vec(),
        parent_lock_hash: f.parent_lock_hash.to_vec(),
        ladder_index: f.ladder_index,
        ladder_value: f.ladder_value.to_vec(),
        lane_flags: u32::from(f.lane_flags.0),
        hub_echo: f.hub_echo.map(Vec::from).unwrap_or_default(),
        next_validator_set_hash: f.next_validator_set_hash.map(Vec::from).unwrap_or_default(),
        next_lane_set_root: f.next_lane_set_root.map(Vec::from).unwrap_or_default(),
    })
}

/// The decoded lock fields. An absent message decodes to the zero fields of
/// a block that carries no lock.
struct LockFields {
    proposal_commit: [u8; 32],
    parent_lock_hash: [u8; 32],
    ladder_index: u64,
    ladder_value: [u8; 32],
    lane_flags: crate::consensus::ldf::lock::LaneFlags,
    hub_echo: Option<[u8; 32]>,
    next_validator_set_hash: Option<[u8; 32]>,
    next_lane_set_root: Option<[u8; 32]>,
}

fn decode_lock_fields(
    proto: Option<pb::ProtoBlockLockFields>,
    what: &str,
) -> Result<LockFields, String> {
    let p = proto.unwrap_or_default();
    let lane_flags = u8::try_from(p.lane_flags).map_err(|_| {
        format!(
            "Invalid {what} lane_flags: {} exceeds one byte",
            p.lane_flags
        )
    })?;
    Ok(LockFields {
        proposal_commit: decode_hash32_or_zero(p.proposal_commit, "proposal_commit")?,
        parent_lock_hash: decode_hash32_or_zero(p.parent_lock_hash, "parent_lock_hash")?,
        ladder_index: p.ladder_index,
        ladder_value: decode_hash32_or_zero(p.ladder_value, "ladder_value")?,
        lane_flags: crate::consensus::ldf::lock::LaneFlags(lane_flags),
        hub_echo: decode_optional_hash32(p.hub_echo, "hub_echo")?,
        next_validator_set_hash: decode_optional_hash32(
            p.next_validator_set_hash,
            "next_validator_set_hash",
        )?,
        next_lane_set_root: decode_optional_hash32(p.next_lane_set_root, "next_lane_set_root")?,
    })
}

/// Ceiling for one encoded block lock: the fixed fields and an LMS H20
/// signature, with room to spare.
const MAX_BLOCK_LOCK_BYTES: usize = 16 * 1024;
/// The most attestations (both lanes) of the LDF certificate a block
/// carries; the decode bound follows from it.
const MAX_BLOCK_LDF_MEMBERS: usize = crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS;
const MAX_SLASHING_REPORT_BYTES: usize = crate::consensus::MAX_SLASHING_EVIDENCE_BYTES;

/// Encode the seat participation record for the wire. Absent stays absent.
fn encode_seat_participation(
    record: &Option<crate::validators::committee::SeatParticipation>,
) -> Option<pb::ProtoSeatParticipation> {
    record.as_ref().map(|r| pb::ProtoSeatParticipation {
        checkpoint: r.checkpoint,
        seats: r.seats.as_bytes().to_vec(),
    })
}

/// Decode a seat participation record, bounding the bitmap before it allocates.
fn decode_seat_participation(
    proto: Option<pb::ProtoSeatParticipation>,
    field: &str,
) -> Result<Option<crate::validators::committee::SeatParticipation>, String> {
    let Some(r) = proto else {
        return Ok(None);
    };
    let seats = crate::validators::committee::SeatBitmap::from_bytes(&r.seats)
        .map_err(|e| format!("Invalid {field}: {e}"))?;
    Ok(Some(crate::validators::committee::SeatParticipation {
        checkpoint: r.checkpoint,
        seats,
    }))
}

#[allow(clippy::all, clippy::pedantic, clippy::nursery)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/budlum.network.rs"));
}

/// Serialize a network payload, keeping the empty-bytes fallback for
/// Behavioral compatibility but LOGGING the error so it is no longer silent.
/// The receiver rejects an empty/invalid payload, so this degrades visibly
/// Rather than corrupting state.
fn serialize_payload_or_log<T: serde::Serialize>(what: &str, value: &T) -> Vec<u8> {
    match serde_json::to_vec(value) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!("Failed to serialize {what} for network payload: {e}");
            Vec::new()
        }
    }
}

/// Same as [`serialize_payload_or_log`] for bincode payloads: a failure is logged, not silent.
fn bincode_payload_or_log<T: serde::Serialize + ?Sized>(what: &str, value: &T) -> Vec<u8> {
    match bincode::serialize(value) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!("Failed to serialize {what} for network payload: {e}");
            Vec::new()
        }
    }
}

/// The largest validator transaction payload a peer may send. Count hints
/// share the same payload-derived budget as the byte ceiling.
const MAX_VALIDATOR_TX_BYTES: usize = 64 * 1024;

fn decode_validator_tx(data: &[u8]) -> Result<crate::validators::ValidatorTx, String> {
    decode_bounded_bincode(data, MAX_VALIDATOR_TX_BYTES)
        .map_err(|e| format!("Invalid validator transaction payload: {e}"))
}

/// The largest `BudTx` payload a peer may send.
const MAX_STORAGE_V3_TX_BYTES: usize = 1 << 20;

fn decode_bud_tx(data: &[u8]) -> Result<crate::bud::tx::BudTx, String> {
    decode_bounded_bincode(data, MAX_STORAGE_V3_TX_BYTES)
        .map_err(|e| format!("Invalid BudTx payload: {e}"))
}

/// The largest `LaneTx` payload a peer may send: a whole transaction. Two
/// conflicting certificates fit once the submitter trims both to the members
/// who signed both; a large double-signing group is convicted over several
/// submissions.
const MAX_LANE_TX_BYTES: usize = crate::network::protocol::MAX_TX_SIZE;

/// The largest `VerifyStarkTx` payload a peer may send.
const MAX_VERIFY_STARK_TX_BYTES: usize = 1 << 20;

fn decode_verify_stark_tx(
    data: &[u8],
) -> Result<crate::aggregation::programs::pcs_claim::VerifyStarkTx, String> {
    decode_bounded_bincode(data, MAX_VERIFY_STARK_TX_BYTES)
        .map_err(|e| format!("Invalid VerifyStark payload: {e}"))
}

/// Decode a peer-supplied transaction-type payload under both a byte ceiling
/// and an aggregate collection-count budget. `what` names the wire union arm
/// in the refusal; fixint encoding and legacy trailing bytes stay compatible.
fn decode_tx_payload<T: serde::de::DeserializeOwned>(data: &[u8], what: &str) -> Result<T, String> {
    decode_bounded_bincode(data, MAX_TRANSACTION_TYPE_PAYLOAD_BYTES)
        .map_err(|e| format!("Invalid {what} payload: {e}"))
}

/// The only transaction wire version this node encodes and accepts. Version 3
/// carries whole content ids, the message envelope and the private transfer
/// bundle, and goes with a signing hash over the whole payload.
const TX_WIRE_VERSION: u32 = 3;

/// Ceiling for nested JSON blobs on the network wire. The bincode paths use
/// the shared decoder above, which additionally bounds collection count hints.
const MAX_WIRE_NESTED_PAYLOAD_BYTES: usize = 1024 * 1024;

fn decode_bounded_json<T: serde::de::DeserializeOwned>(
    data: &[u8],
    what: &str,
) -> Result<T, String> {
    if data.len() > MAX_WIRE_NESTED_PAYLOAD_BYTES {
        return Err(format!("{what} exceeds size limit"));
    }
    serde_json::from_slice(data).map_err(|e| format!("Invalid {what}: {e}"))
}

impl From<&Transaction> for pb::ProtoTransaction {
    fn from(tx: &Transaction) -> Self {
        let (tx_type_i32, type_payload) = match &tx.tx_type {
            TransactionType::Transfer => (pb::ProtoTransactionType::Transfer as i32, None),
            TransactionType::Stake => (pb::ProtoTransactionType::Stake as i32, None),
            TransactionType::Delegate { validator } => (
                pb::ProtoTransactionType::Delegate as i32,
                Some(pb::proto_transaction::TypePayload::Delegation(
                    pb::ProtoDelegation {
                        validator: validator.as_bytes().to_vec(),
                    },
                )),
            ),
            TransactionType::Undelegate { validator } => (
                pb::ProtoTransactionType::Undelegate as i32,
                Some(pb::proto_transaction::TypePayload::Delegation(
                    pb::ProtoDelegation {
                        validator: validator.as_bytes().to_vec(),
                    },
                )),
            ),
            TransactionType::WithdrawDelegation { validator } => (
                pb::ProtoTransactionType::WithdrawDelegation as i32,
                Some(pb::proto_transaction::TypePayload::Delegation(
                    pb::ProtoDelegation {
                        validator: validator.as_bytes().to_vec(),
                    },
                )),
            ),
            TransactionType::Redelegate {
                from_validator,
                to_validator,
            } => (
                pb::ProtoTransactionType::Redelegate as i32,
                Some(pb::proto_transaction::TypePayload::Redelegate(
                    pb::ProtoRedelegate {
                        from_validator: from_validator.as_bytes().to_vec(),
                        to_validator: to_validator.as_bytes().to_vec(),
                    },
                )),
            ),
            TransactionType::ClaimRewards { validator } => (
                pb::ProtoTransactionType::ClaimRewards as i32,
                Some(pb::proto_transaction::TypePayload::Delegation(
                    pb::ProtoDelegation {
                        validator: validator.as_bytes().to_vec(),
                    },
                )),
            ),
            TransactionType::SetValidatorCommission { commission_ppm } => (
                pb::ProtoTransactionType::SetValidatorCommission as i32,
                Some(pb::proto_transaction::TypePayload::ValidatorCommission(
                    pb::ProtoValidatorCommission {
                        commission_ppm: *commission_ppm,
                    },
                )),
            ),
            TransactionType::RegisterConsensusKeys(registration) => (
                pb::ProtoTransactionType::RegisterConsensusKeys as i32,
                Some(pb::proto_transaction::TypePayload::RegisterConsensusKeys(
                    pb::ProtoConsensusKeyRegistration {
                        scheme_id: registration.scheme_id.clone(),
                        bls_public_key: registration.bls_public_key.clone(),
                        pop_signature: registration.pop_signature.clone(),
                        lane_key: registration.lane_key.clone(),
                        hcle_commitment: registration.hcle_commitment.to_vec(),
                        hcle_length: registration.hcle_length,
                    },
                )),
            ),
            TransactionType::AiOperatorBond => {
                (pb::ProtoTransactionType::AiOperatorBond as i32, None)
            }
            TransactionType::AiOperatorUnbond => {
                (pb::ProtoTransactionType::AiOperatorUnbond as i32, None)
            }
            TransactionType::AiOperatorWithdraw => {
                (pb::ProtoTransactionType::AiOperatorWithdraw as i32, None)
            }
            TransactionType::Unstake => (pb::ProtoTransactionType::Unstake as i32, None),
            TransactionType::Vote => (pb::ProtoTransactionType::Vote as i32, None),
            TransactionType::ContractCall => (pb::ProtoTransactionType::ContractCall as i32, None),
            TransactionType::BnsCreateOffer => {
                (pb::ProtoTransactionType::BnsCreateOffer as i32, None)
            }
            TransactionType::BnsCancelOffer => {
                (pb::ProtoTransactionType::BnsCancelOffer as i32, None)
            }
            TransactionType::BnsBuyName => (pb::ProtoTransactionType::BnsBuyName as i32, None),
            TransactionType::BnsSetAddress => {
                (pb::ProtoTransactionType::BnsSetAddress as i32, None)
            }
            TransactionType::BnsSetPrimary => {
                (pb::ProtoTransactionType::BnsSetPrimary as i32, None)
            }
            TransactionType::BnsSetRecords => {
                (pb::ProtoTransactionType::BnsSetRecords as i32, None)
            }
            TransactionType::BnsSetContent => {
                (pb::ProtoTransactionType::BnsSetContent as i32, None)
            }
            TransactionType::BnsRegisterSubdomain => {
                (pb::ProtoTransactionType::BnsRegisterSubdomain as i32, None)
            }
            TransactionType::BnsRemoveSubdomain => {
                (pb::ProtoTransactionType::BnsRemoveSubdomain as i32, None)
            }
            TransactionType::BnsSetSubdomainContent => (
                pb::ProtoTransactionType::BnsSetSubdomainContent as i32,
                None,
            ),
            TransactionType::BnsSetStorage => {
                (pb::ProtoTransactionType::BnsSetStorage as i32, None)
            }
            TransactionType::BnsRenew => (pb::ProtoTransactionType::BnsRenew as i32, None),
            TransactionType::BnsTransfer => (pb::ProtoTransactionType::BnsTransfer as i32, None),
            TransactionType::NftMint => (pb::ProtoTransactionType::NftMint as i32, None),
            TransactionType::NftTransfer => (pb::ProtoTransactionType::NftTransfer as i32, None),
            TransactionType::NftBurn => (pb::ProtoTransactionType::NftBurn as i32, None),
            TransactionType::NftBoost { nft_id, amount } => (
                pb::ProtoTransactionType::NftBoost as i32,
                Some(pb::proto_transaction::TypePayload::NftBoost(
                    pb::ProtoNftBoost {
                        nft_id: *nft_id,
                        amount: *amount,
                    },
                )),
            ),
            TransactionType::NftUpdateLight { nft_id, delta_mcd } => (
                pb::ProtoTransactionType::NftUpdateLight as i32,
                Some(pb::proto_transaction::TypePayload::NftUpdateLight(
                    pb::ProtoNftUpdateLight {
                        nft_id: *nft_id,
                        delta_mcd: *delta_mcd,
                    },
                )),
            ),
            TransactionType::NftTag { nft_id, tag } => (
                pb::ProtoTransactionType::NftTag as i32,
                Some(pb::proto_transaction::TypePayload::NftTag(
                    pb::ProtoNftTag {
                        nft_id: *nft_id,
                        tag: tag.clone(),
                    },
                )),
            ),
            TransactionType::UniversalRelay(ext_tx) => (
                pb::ProtoTransactionType::UniversalRelay as i32,
                Some(pb::proto_transaction::TypePayload::UniversalRelay(
                    convert_ext_tx_to_proto(ext_tx),
                )),
            ),
            TransactionType::RelayerResult(res) => (
                pb::ProtoTransactionType::RelayerResult as i32,
                Some(pb::proto_transaction::TypePayload::RelayerResult(
                    convert_relayer_result_to_proto(res),
                )),
            ),
            TransactionType::AiOfferData { cid, price } => (
                pb::ProtoTransactionType::AiOfferData as i32,
                Some(pb::proto_transaction::TypePayload::AiOfferData(
                    pb::ProtoAiOfferData {
                        cid: cid.canonical_bytes().to_vec(),
                        price: *price,
                    },
                )),
            ),
            TransactionType::AiPurchaseData { offer_id } => (
                pb::ProtoTransactionType::AiPurchaseData as i32,
                Some(pb::proto_transaction::TypePayload::AiPurchaseData(
                    pb::ProtoAiPurchaseData {
                        offer_id: *offer_id,
                    },
                )),
            ),
            TransactionType::BudlumxyzRegisterApp {
                name,
                category,
                website_url,
                manifest_id,
            } => (
                pb::ProtoTransactionType::HubRegisterApp as i32,
                Some(pb::proto_transaction::TypePayload::HubRegisterApp(
                    pb::ProtoHubRegisterApp {
                        name: name.clone(),
                        category: convert_app_category_to_proto(category) as i32,
                        website_url: website_url.clone(),
                        manifest_id: manifest_id
                            .map(|m| m.canonical_bytes().to_vec())
                            .unwrap_or_default(),
                    },
                )),
            ),
            TransactionType::BudlumxyzAttestApp { app_id } => (
                pb::ProtoTransactionType::HubAttestApp as i32,
                Some(pb::proto_transaction::TypePayload::HubAttestApp(
                    pb::ProtoHubAttestApp { app_id: *app_id },
                )),
            ),
            TransactionType::StateUpdate {
                domain_id,
                domain_height,
                state_updates,
            } => (
                pb::ProtoTransactionType::StateUpdate as i32,
                Some(pb::proto_transaction::TypePayload::StateUpdate(
                    pb::ProtoStateUpdate {
                        domain_id: *domain_id,
                        domain_height: *domain_height,
                        state_updates: state_updates
                            .iter()
                            .map(|(addr, nonce)| pb::ProtoStateUpdateEntry {
                                address: addr.as_bytes().to_vec(),
                                nonce: *nonce,
                            })
                            .collect(),
                    },
                )),
            ),
            TransactionType::Identity(identity_tx) => (
                pb::ProtoTransactionType::Identity as i32,
                Some(pb::proto_transaction::TypePayload::Identity(
                    pb::ProtoIdentityTx {
                        data: bincode_payload_or_log("IdentityTx", identity_tx),
                    },
                )),
            ),
            TransactionType::PoaOnboarding(poa_tx) => (
                pb::ProtoTransactionType::PoaOnboarding as i32,
                Some(pb::proto_transaction::TypePayload::PoaOnboarding(
                    pb::ProtoPoaOnboardingTx {
                        data: bincode_payload_or_log("PoaOnboardingTx", poa_tx),
                    },
                )),
            ),
            TransactionType::RoleBond { role } => (
                pb::ProtoTransactionType::RoleBond as i32,
                Some(pb::proto_transaction::TypePayload::RoleBond(
                    pb::ProtoRoleBond { role: *role },
                )),
            ),
            TransactionType::BridgeBurn(burn) => (
                pb::ProtoTransactionType::BridgeBurn as i32,
                Some(pb::proto_transaction::TypePayload::BridgeBurn(
                    pb::ProtoBridgeBurn {
                        data: bincode_payload_or_log("BridgeBurnTx", burn),
                    },
                )),
            ),
            TransactionType::Validator(validator_tx) => (
                pb::ProtoTransactionType::Validator as i32,
                Some(pb::proto_transaction::TypePayload::Validator(
                    pb::ProtoValidatorTx {
                        data: bincode_payload_or_log("ValidatorTx", validator_tx),
                    },
                )),
            ),
            TransactionType::Bud(storage_tx) => (
                pb::ProtoTransactionType::Bud as i32,
                Some(pb::proto_transaction::TypePayload::Bud(pb::ProtoBudTx {
                    data: bincode_payload_or_log("BudTx", storage_tx.as_ref()),
                })),
            ),
            TransactionType::Lane(lane_tx) => (
                pb::ProtoTransactionType::Lane as i32,
                Some(pb::proto_transaction::TypePayload::Lane(pb::ProtoLaneTx {
                    data: bincode_payload_or_log("LaneTx", lane_tx),
                })),
            ),
            TransactionType::AuthPolicy(policy_tx) => (
                pb::ProtoTransactionType::AuthPolicy as i32,
                Some(pb::proto_transaction::TypePayload::AuthPolicy(
                    pb::ProtoAuthPolicyTx {
                        data: bincode_payload_or_log("AuthPolicyTx", policy_tx.as_ref()),
                    },
                )),
            ),
            TransactionType::VerifyStark(verify_tx) => (
                pb::ProtoTransactionType::VerifyStark as i32,
                Some(pb::proto_transaction::TypePayload::VerifyStark(
                    pb::ProtoVerifyStarkTx {
                        data: bincode_payload_or_log("VerifyStarkTx", verify_tx.as_ref()),
                    },
                )),
            ),
            TransactionType::CrossDomainMessage(message) => (
                pb::ProtoTransactionType::CrossDomainMessage as i32,
                Some(pb::proto_transaction::TypePayload::CrossDomainMessage(
                    pb::ProtoCrossDomainMessageTx {
                        data: bincode_payload_or_log("CrossDomainMessage", message),
                    },
                )),
            ),
            TransactionType::RelayCrossDomainMessage(message) => (
                pb::ProtoTransactionType::RelayCrossDomainMessage as i32,
                Some(pb::proto_transaction::TypePayload::RelayCrossDomainMessage(
                    cross_domain_message_to_proto(message),
                )),
            ),
            TransactionType::RoleUnbond { role } => (
                pb::ProtoTransactionType::RoleUnbond as i32,
                Some(pb::proto_transaction::TypePayload::RoleUnbond(
                    pb::ProtoRoleBond { role: *role },
                )),
            ),
            TransactionType::CanaryCommit { commitment } => (
                pb::ProtoTransactionType::CanaryCommit as i32,
                Some(pb::proto_transaction::TypePayload::CanaryCommit(
                    pb::ProtoCanaryCommit {
                        commitment: commitment.to_vec(),
                    },
                )),
            ),
            TransactionType::RegisterHcle { commitment, length } => (
                pb::ProtoTransactionType::RegisterHcle as i32,
                Some(pb::proto_transaction::TypePayload::RegisterHcle(
                    pb::ProtoHcleRegistration {
                        commitment: commitment.to_vec(),
                        length: *length,
                    },
                )),
            ),
            TransactionType::CanaryReveal { canary, proof } => (
                pb::ProtoTransactionType::CanaryReveal as i32,
                Some(pb::proto_transaction::TypePayload::CanaryReveal(
                    pb::ProtoCanaryReveal {
                        canary: u32::from(*canary),
                        proof: proof.clone(),
                    },
                )),
            ),
            TransactionType::RoleWithdraw { role } => (
                pb::ProtoTransactionType::RoleWithdraw as i32,
                Some(pb::proto_transaction::TypePayload::RoleWithdraw(
                    pb::ProtoRoleBond { role: *role },
                )),
            ),
            TransactionType::Vault(vault_tx) => (
                pb::ProtoTransactionType::Vault as i32,
                Some(pb::proto_transaction::TypePayload::Vault(
                    pb::ProtoVaultTx {
                        data: bincode_payload_or_log("VaultTx", vault_tx),
                    },
                )),
            ),
            TransactionType::ExternalDomain(external_tx) => (
                pb::ProtoTransactionType::ExternalDomain as i32,
                Some(pb::proto_transaction::TypePayload::ExternalDomain(
                    pb::ProtoExternalDomainTx {
                        data: bincode_payload_or_log("ExternalDomainTx", external_tx),
                    },
                )),
            ),
            TransactionType::Settlement(settlement_tx) => (
                pb::ProtoTransactionType::Settlement as i32,
                Some(pb::proto_transaction::TypePayload::Settlement(
                    pb::ProtoSettlementTx {
                        data: bincode_payload_or_log("SettlementTx", settlement_tx),
                    },
                )),
            ),
            TransactionType::Bridge(bridge_tx) => (
                pb::ProtoTransactionType::Bridge as i32,
                Some(pb::proto_transaction::TypePayload::Bridge(
                    pb::ProtoBridgeTx {
                        data: bincode_payload_or_log("BridgeTx", bridge_tx),
                    },
                )),
            ),
            TransactionType::AiModelRegister(spec) => (
                pb::ProtoTransactionType::AiModelRegister as i32,
                Some(pb::proto_transaction::TypePayload::AiModelRegister(
                    pb::ProtoAiModelRegister {
                        model_id: spec.model_id.0.to_vec(),
                        model_hash: spec.model_hash.to_vec(),
                        owner: spec.owner.to_string(),
                        min_verifier_count: spec.min_verifier_count,
                        agreement_threshold: spec.agreement_threshold,
                        max_input_ref_bytes: spec.max_input_ref_bytes,
                        max_output_ref_bytes: spec.max_output_ref_bytes,
                        request_deadline_blocks: spec.request_deadline_blocks,
                        result_deadline_blocks: spec.result_deadline_blocks,
                        version: spec.version,
                        active: spec.active,
                        execution_weights_digest: spec
                            .execution_weights_digest
                            .map(|d| d.to_vec())
                            .unwrap_or_default(),
                        execution_dims: spec
                            .execution_dims
                            .as_ref()
                            .map(|dims| dims.iter().map(|d| u32::from(*d)).collect())
                            .unwrap_or_default(),
                        modality_bits: spec.modalities.bits(),
                        require_execution_proof: spec.require_execution_proof,
                        execution_program_hash: spec
                            .execution_program_hash
                            .map(|d| d.to_vec())
                            .unwrap_or_default(),
                        execution_class: u32::from(spec.execution_class),
                    },
                )),
            ),
            TransactionType::AiInferenceRequest(req) => (
                pb::ProtoTransactionType::AiInferenceRequest as i32,
                Some(pb::proto_transaction::TypePayload::AiInferenceRequest(
                    pb::ProtoAiInferenceRequest {
                        request_id: req.request_id.0.to_vec(),
                        requester: req.requester.to_string(),
                        model_id: req.model_id.0.to_vec(),
                        input_commitment: req.input_commitment.to_vec(),
                        input_ref: req.input_ref.as_slice().to_vec(),
                        max_fee: req.max_fee,
                        callback: req
                            .callback
                            .map(|addr| addr.to_string())
                            .unwrap_or_default(),
                        submitted_at_block: req.submitted_at_block,
                        deadline_block: req.deadline_block,
                        effort_tenths: u32::from(req.effort.tenths()),
                        perception: req.perception.clone().map(|p| pb::ProtoPerceptionRequest {
                            asset_id: p.asset_id.0.to_vec(),
                            content_id: p.content_id.canonical_bytes().to_vec(),
                            kind_tag: u32::from(p.kind.perception_tag()),
                            declared_units: p.declared_units,
                        }),
                    },
                )),
            ),
            TransactionType::AiInferenceResult(res) => (
                pb::ProtoTransactionType::AiInferenceResult as i32,
                Some(pb::proto_transaction::TypePayload::AiInferenceResult(
                    pb::ProtoAiInferenceResult {
                        request_id: res.request_id.0.to_vec(),
                        verifier: res.verifier.to_string(),
                        output_commitment: res.output_commitment.to_vec(),
                        output_ref: res.output_ref.as_slice().to_vec(),
                        result_nonce: res.result_nonce,
                        signature: res.signature.clone(),
                        submitted_at_block: res.submitted_at_block,
                    },
                )),
            ),
            TransactionType::AiFeeReclaim(request_id) => (
                pb::ProtoTransactionType::AiFeeReclaim as i32,
                Some(pb::proto_transaction::TypePayload::AiFeeReclaim(
                    pb::ProtoAiFeeReclaim {
                        request_id: request_id.0.to_vec(),
                    },
                )),
            ),
            TransactionType::AiModelDeactivate(model_id) => (
                pb::ProtoTransactionType::AiModelDeactivate as i32,
                Some(pb::proto_transaction::TypePayload::AiModelDeactivate(
                    pb::ProtoAiModelDeactivate {
                        model_id: model_id.0.to_vec(),
                    },
                )),
            ),
            TransactionType::AiModelReactivate(model_id) => (
                pb::ProtoTransactionType::AiModelReactivate as i32,
                Some(pb::proto_transaction::TypePayload::AiModelReactivate(
                    pb::ProtoAiModelDeactivate {
                        model_id: model_id.0.to_vec(),
                    },
                )),
            ),
            TransactionType::AiRequestCancel(request_id) => (
                pb::ProtoTransactionType::AiRequestCancel as i32,
                Some(pb::proto_transaction::TypePayload::AiRequestCancel(
                    pb::ProtoAiFeeReclaim {
                        request_id: request_id.0.to_vec(),
                    },
                )),
            ),
            TransactionType::AiDisputeSlash {
                request_id,
                verifier,
            } => (
                pb::ProtoTransactionType::AiDisputeSlash as i32,
                Some(pb::proto_transaction::TypePayload::AiDisputeSlash(
                    pb::ProtoAiDisputeSlash {
                        request_id: request_id.0.to_vec(),
                        verifier: verifier.0.to_vec(),
                    },
                )),
            ),
            // AiAgentPayment now uses dedicated proto type instead of
            // AiFeeReclaim (type collision - 4 tx types sharing same enum).
            TransactionType::AiAgentPayment(payment) => (
                pb::ProtoTransactionType::AiAgentPayment as i32,
                Some(pb::proto_transaction::TypePayload::AiAgentPayment(
                    pb::ProtoAiAgentPayment {
                        payment_id: payment.payment_id.to_vec(),
                        from_agent: payment.from_agent.as_bytes().to_vec(),
                        to_agent: payment.to_agent.as_bytes().to_vec(),
                        amount: payment.amount,
                        request_id: payment
                            .request_id
                            .as_ref()
                            .map(|r| r.0.to_vec())
                            .unwrap_or_default(),
                        require_proof: payment.require_proof,
                        submitted_at_block: payment.submitted_at_block,
                        expiry_block: payment.expiry_block,
                    },
                )),
            ),
            TransactionType::AiAgentPaymentRelease(payment_id) => (
                pb::ProtoTransactionType::AiAgentPaymentRelease as i32,
                Some(pb::proto_transaction::TypePayload::AiAgentPaymentRelease(
                    pb::ProtoAiAgentPaymentRelease {
                        payment_id: payment_id.to_vec(),
                    },
                )),
            ),
            TransactionType::AiAgentPaymentReclaim(payment_id) => (
                pb::ProtoTransactionType::AiAgentPaymentReclaim as i32,
                Some(pb::proto_transaction::TypePayload::AiAgentPaymentReclaim(
                    pb::ProtoAiAgentPaymentReclaim {
                        payment_id: payment_id.to_vec(),
                    },
                )),
            ),
            TransactionType::PollenRegisterDataAsset(asset) => (
                pb::ProtoTransactionType::PollenRegisterDataAsset as i32,
                Some(pb::proto_transaction::TypePayload::PollenRegisterDataAsset(
                    pb::ProtoPollenDataAsset {
                        data: bincode_payload_or_log("DataAsset", asset),
                    },
                )),
            ),
            TransactionType::PollenAuthorizeSale(authorization) => (
                pb::ProtoTransactionType::PollenAuthorizeSale as i32,
                Some(pb::proto_transaction::TypePayload::PollenAuthorizeSale(
                    pb::ProtoPollenSaleAuthorization {
                        data: bincode_payload_or_log("SaleAuthorization", authorization),
                    },
                )),
            ),
            TransactionType::PollenGrantAccess(grant) => (
                pb::ProtoTransactionType::PollenGrantAccess as i32,
                Some(pb::proto_transaction::TypePayload::PollenGrantAccess(
                    pb::ProtoPollenAccessGrant {
                        data: bincode_payload_or_log("AccessGrant", grant),
                    },
                )),
            ),
            TransactionType::PollenRevokeGrant(grant_id) => (
                pb::ProtoTransactionType::PollenRevokeGrant as i32,
                Some(pb::proto_transaction::TypePayload::PollenRevokeGrant(
                    pb::ProtoPollenId {
                        id: grant_id.0.to_vec(),
                    },
                )),
            ),
            TransactionType::PollenRevokeDataAsset(asset_id) => (
                pb::ProtoTransactionType::PollenRevokeDataAsset as i32,
                Some(pb::proto_transaction::TypePayload::PollenRevokeDataAsset(
                    pb::ProtoPollenId {
                        id: asset_id.0.to_vec(),
                    },
                )),
            ),
            TransactionType::PrivateTransferSubmit(sub) => (
                pb::ProtoTransactionType::PrivateTransferSubmit as i32,
                Some(pb::proto_transaction::TypePayload::PrivateTransferSubmit(
                    pb::ProtoPrivateTransferSubmit {
                        spent_commitments: sub
                            .spent_commitments
                            .iter()
                            .map(|c| c.to_vec())
                            .collect(),
                        nullifiers: sub.nullifiers.iter().map(|n| n.to_vec()).collect(),
                        output_commitments: sub
                            .output_commitments
                            .iter()
                            .map(|c| c.to_vec())
                            .collect(),
                        authorization_sig: sub.authorization_sig.clone(),
                        public_digest: sub.public_digest.to_vec(),
                        nullifier_proofs: sub.nullifier_proofs.iter().map(|p| p.to_vec()).collect(),
                        proof_bundle: sub
                            .proof_bundle
                            .as_ref()
                            .map(|bundle| bincode_payload_or_log("private transfer bundle", bundle))
                            .unwrap_or_default(),
                    },
                )),
            ),
            TransactionType::PrivacyNoteInsert(commitment) => (
                pb::ProtoTransactionType::PrivacyNoteInsert as i32,
                Some(pb::proto_transaction::TypePayload::PrivacyNoteInsert(
                    pb::ProtoPrivacyNoteInsert {
                        commitment: commitment.to_vec(),
                    },
                )),
            ),
            TransactionType::AiAttachExecutionProof { request_id, proof } => (
                pb::ProtoTransactionType::AiAttachExecutionProof as i32,
                Some(pb::proto_transaction::TypePayload::AiAttachExecutionProof(
                    pb::ProtoAiAttachExecutionProof {
                        request_id: request_id.0.to_vec(),
                        model_id: proof.model_id.0.to_vec(),
                        input_commitment: proof.input_commitment.to_vec(),
                        output_commitment: proof.output_commitment.to_vec(),
                        program_hash: proof.program_hash.to_vec(),
                        proof_bytes: proof.proof_bytes.clone(),
                        steps: proof.steps,
                        gas_used: proof.gas_used,
                        weights_digest: proof
                            .weights_digest
                            .map(|d| d.to_vec())
                            .unwrap_or_default(),
                        public_inputs: proof.public_inputs.as_ref().map(|pi| {
                            pb::ProtoAiExecutionPublicInputs {
                                chain_id: pi.chain_id,
                                program_hash: pi.program_hash.to_vec(),
                                initial_state_root: pi.initial_state_root.to_vec(),
                                final_state_root: pi.final_state_root.to_vec(),
                                sender: pi.sender,
                                nonce: pi.nonce,
                                block_height: pi.block_height,
                                memory_words: pi.memory_words,
                                gas_limit: pi.gas_limit,
                                gas_used: pi.gas_used,
                                exit_code: pi.exit_code,
                                trace_len: pi.trace_len,
                                event_digest: pi.event_digest.to_vec(),
                                state_writes_digest: pi.state_writes_digest.to_vec(),
                            }
                        }),
                        model_weights: proof.model_weights.as_ref().map(|w| {
                            pb::ProtoAiExecutionWeights {
                                weights: w.weights.clone(),
                                biases: w.biases.clone(),
                            }
                        }),
                    },
                )),
            ),
        };

        Self {
            from: tx.from.to_string(),
            to: tx.to.to_string(),
            amount: tx.amount,
            fee: tx.fee,
            max_fee: tx.max_fee,
            priority_fee: tx.priority_fee,
            nonce: tx.nonce,
            data: tx.data.clone(),
            timestamp: tx.timestamp.to_string(),
            hash: tx.hash.clone(),
            signature: tx.signature.clone().unwrap_or_default(),
            chain_id: tx.chain_id,
            signature_version: tx.signature_version,
            tx_type: tx_type_i32,
            wire_version: TX_WIRE_VERSION,
            type_payload,
            auth_claim: tx.auth_claim.map(Vec::from).unwrap_or_default(),
            claim_refs: tx.claim_refs.concat(),
            proofs: if tx.proofs.is_empty() {
                Vec::new()
            } else {
                bincode::serialize(&tx.proofs)
                    .unwrap_or_else(|_| b"budlum/serialize-failed/proofs".to_vec())
            },
            custody_proofs: if tx.custody_proofs.is_empty() {
                Vec::new()
            } else {
                bincode_payload_or_log("custody proofs", &tx.custody_proofs)
            },
            signer_public_key: tx.signer_public_key.clone(),
            authorization: tx
                .authorization
                .as_ref()
                .map(|auth| pb::ProtoMultisigAuthorization {
                    scheme_id: auth.scheme_id.clone(),
                    owners: auth.owners.clone(),
                    threshold: auth.threshold,
                    signatures: auth
                        .signatures
                        .iter()
                        .map(|(public_key, signature)| pb::ProtoOwnerSignature {
                            public_key: public_key.clone(),
                            signature: signature.clone(),
                        })
                        .collect(),
                }),
        }
    }
}

/// Whether a peer receives `tx` as this node holds it.
///
/// The signing hash covers the whole payload, so a value the wire form
/// normalises (an empty list where the peer reads none) reaches every peer
/// under a hash that no longer matches. This node would admit the
/// transaction, put it in a block, and every other node would refuse the
/// block.
///
/// # Errors
///
/// A message when no peer can decode the transaction, or decodes another one.
pub fn check_wire_form(tx: &Transaction) -> Result<(), String> {
    use prost::Message;
    let wire = pb::ProtoTransaction::from(tx);
    let size = wire.encoded_len();
    if size > crate::network::protocol::MAX_TX_SIZE {
        return Err(format!(
            "no peer takes the transaction: it encodes to {size} bytes"
        ));
    }
    match Transaction::try_from(wire) {
        Ok(received) if received == *tx => Ok(()),
        Ok(_) => {
            Err("the transaction is not in its wire form: a peer would read another one".into())
        }
        Err(e) => Err(format!("no peer can decode the transaction: {e}")),
    }
}

fn convert_ext_tx_to_proto(
    ext: &crate::core::transaction::ExternalTransaction,
) -> pb::ProtoUniversalRelay {
    let (chain_type, custom_id) = match ext.chain {
        crate::core::transaction::ExternalChain::Ethereum => {
            (pb::proto_external_chain::ChainType::Ethereum as i32, 0)
        }
        crate::core::transaction::ExternalChain::Solana => {
            (pb::proto_external_chain::ChainType::Solana as i32, 0)
        }
        crate::core::transaction::ExternalChain::Bitcoin => {
            (pb::proto_external_chain::ChainType::Bitcoin as i32, 0)
        }
        crate::core::transaction::ExternalChain::Avalanche => {
            (pb::proto_external_chain::ChainType::Avalanche as i32, 0)
        }
        crate::core::transaction::ExternalChain::Polygon => {
            (pb::proto_external_chain::ChainType::Polygon as i32, 0)
        }
        crate::core::transaction::ExternalChain::Arbitrum => {
            (pb::proto_external_chain::ChainType::Arbitrum as i32, 0)
        }
        crate::core::transaction::ExternalChain::Optimism => {
            (pb::proto_external_chain::ChainType::Optimism as i32, 0)
        }
        crate::core::transaction::ExternalChain::Custom(id) => {
            (pb::proto_external_chain::ChainType::Custom as i32, id)
        }
    };
    pb::ProtoUniversalRelay {
        chain: Some(pb::ProtoExternalChain {
            chain_type,
            custom_id,
        }),
        target_address: ext.target_address.clone(),
        payload: ext.payload.clone(),
        external_nonce: ext.external_nonce,
    }
}

fn convert_proto_to_ext_tx(
    proto: &pb::ProtoUniversalRelay,
) -> Result<crate::core::transaction::ExternalTransaction, String> {
    let chain_proto = proto.chain.as_ref().ok_or("Missing external chain")?;
    let chain = match pb::proto_external_chain::ChainType::try_from(chain_proto.chain_type) {
        Ok(pb::proto_external_chain::ChainType::Ethereum) => {
            crate::core::transaction::ExternalChain::Ethereum
        }
        Ok(pb::proto_external_chain::ChainType::Solana) => {
            crate::core::transaction::ExternalChain::Solana
        }
        Ok(pb::proto_external_chain::ChainType::Bitcoin) => {
            crate::core::transaction::ExternalChain::Bitcoin
        }
        Ok(pb::proto_external_chain::ChainType::Avalanche) => {
            crate::core::transaction::ExternalChain::Avalanche
        }
        Ok(pb::proto_external_chain::ChainType::Polygon) => {
            crate::core::transaction::ExternalChain::Polygon
        }
        Ok(pb::proto_external_chain::ChainType::Arbitrum) => {
            crate::core::transaction::ExternalChain::Arbitrum
        }
        Ok(pb::proto_external_chain::ChainType::Optimism) => {
            crate::core::transaction::ExternalChain::Optimism
        }
        Ok(pb::proto_external_chain::ChainType::Custom) => {
            crate::core::transaction::ExternalChain::Custom(chain_proto.custom_id)
        }
        Err(_) => return Err("Invalid external chain type".into()),
    };
    Ok(crate::core::transaction::ExternalTransaction {
        chain,
        target_address: proto.target_address.clone(),
        payload: proto.payload.clone(),
        external_nonce: proto.external_nonce,
    })
}

fn convert_app_category_to_proto(
    cat: &crate::budlumxyz::types::AppCategory,
) -> pb::proto_hub_register_app::AppCategoryProto {
    match cat {
        crate::budlumxyz::types::AppCategory::SocialFi => {
            pb::proto_hub_register_app::AppCategoryProto::SocialFi
        }
        crate::budlumxyz::types::AppCategory::DeFi => {
            pb::proto_hub_register_app::AppCategoryProto::DeFi
        }
        crate::budlumxyz::types::AppCategory::Storage => {
            pb::proto_hub_register_app::AppCategoryProto::Storage
        }
        crate::budlumxyz::types::AppCategory::Gaming => {
            pb::proto_hub_register_app::AppCategoryProto::Gaming
        }
        crate::budlumxyz::types::AppCategory::Infrastructure => {
            pb::proto_hub_register_app::AppCategoryProto::Infrastructure
        }
        crate::budlumxyz::types::AppCategory::Other => {
            pb::proto_hub_register_app::AppCategoryProto::Other
        }
    }
}

fn convert_proto_to_app_category(
    cat_i32: i32,
) -> Result<crate::budlumxyz::types::AppCategory, String> {
    match pb::proto_hub_register_app::AppCategoryProto::try_from(cat_i32) {
        Ok(pb::proto_hub_register_app::AppCategoryProto::SocialFi) => {
            Ok(crate::budlumxyz::types::AppCategory::SocialFi)
        }
        Ok(pb::proto_hub_register_app::AppCategoryProto::DeFi) => {
            Ok(crate::budlumxyz::types::AppCategory::DeFi)
        }
        Ok(pb::proto_hub_register_app::AppCategoryProto::Storage) => {
            Ok(crate::budlumxyz::types::AppCategory::Storage)
        }
        Ok(pb::proto_hub_register_app::AppCategoryProto::Gaming) => {
            Ok(crate::budlumxyz::types::AppCategory::Gaming)
        }
        Ok(pb::proto_hub_register_app::AppCategoryProto::Infrastructure) => {
            Ok(crate::budlumxyz::types::AppCategory::Infrastructure)
        }
        Ok(pb::proto_hub_register_app::AppCategoryProto::Other) => {
            Ok(crate::budlumxyz::types::AppCategory::Other)
        }
        Err(_) => Err("Invalid AppCategoryProto value".into()),
    }
}

/// A cross-domain message on the wire. The sender envelope is not carried:
/// the only transaction that carries a message on its own
/// (`RelayCrossDomainMessage`) refuses a non-empty envelope, and the relayer
/// result never read it.
fn cross_domain_message_to_proto(
    msg: &crate::cross_domain::message::CrossDomainMessage,
) -> pb::ProtoCrossDomainMessagePayload {
    let kind = match &msg.kind {
        crate::cross_domain::message::MessageKind::BridgeLock => pb::ProtoMessageKind {
            kind_type: pb::proto_message_kind::KindType::BridgeLock as i32,
            custom_bytes: Vec::new(),
        },
        crate::cross_domain::message::MessageKind::BridgeMint => pb::ProtoMessageKind {
            kind_type: pb::proto_message_kind::KindType::BridgeMint as i32,
            custom_bytes: Vec::new(),
        },
        crate::cross_domain::message::MessageKind::BridgeBurn => pb::ProtoMessageKind {
            kind_type: pb::proto_message_kind::KindType::BridgeBurn as i32,
            custom_bytes: Vec::new(),
        },
        crate::cross_domain::message::MessageKind::BridgeUnlock => pb::ProtoMessageKind {
            kind_type: pb::proto_message_kind::KindType::BridgeUnlock as i32,
            custom_bytes: Vec::new(),
        },
        crate::cross_domain::message::MessageKind::Custom(b) => pb::ProtoMessageKind {
            kind_type: pb::proto_message_kind::KindType::Custom as i32,
            custom_bytes: b.clone(),
        },
    };
    pb::ProtoCrossDomainMessagePayload {
        message_id: hex::encode(msg.message_id),
        correlation_id: msg.correlation_id.map(hex::encode).unwrap_or_default(),
        source_domain: format!("{}", msg.source_domain),
        target_domain: format!("{}", msg.target_domain),
        source_height: msg.source_height,
        event_index: msg.event_index,
        nonce: msg.nonce,
        sender: msg.sender.to_string(),
        recipient: msg.recipient.to_string(),
        payload_hash: hex::encode(msg.payload_hash),
        kind: Some(kind),
        expiry_height: msg.expiry_height,
        source_quantum_class: u32::from(crate::cross_domain::message::quantum_class_code(
            msg.source_quantum_class,
        )),
        sender_public_key: msg.sender_public_key.clone(),
        sender_signature: msg.sender_signature.clone(),
    }
}

fn convert_relayer_result_to_proto(
    res: &crate::core::transaction::RelayerExternalResult,
) -> pb::ProtoRelayerResult {
    let (chain_type, custom_id) = match res.chain {
        crate::core::transaction::ExternalChain::Ethereum => {
            (pb::proto_external_chain::ChainType::Ethereum as i32, 0)
        }
        crate::core::transaction::ExternalChain::Solana => {
            (pb::proto_external_chain::ChainType::Solana as i32, 0)
        }
        crate::core::transaction::ExternalChain::Bitcoin => {
            (pb::proto_external_chain::ChainType::Bitcoin as i32, 0)
        }
        crate::core::transaction::ExternalChain::Avalanche => {
            (pb::proto_external_chain::ChainType::Avalanche as i32, 0)
        }
        crate::core::transaction::ExternalChain::Polygon => {
            (pb::proto_external_chain::ChainType::Polygon as i32, 0)
        }
        crate::core::transaction::ExternalChain::Arbitrum => {
            (pb::proto_external_chain::ChainType::Arbitrum as i32, 0)
        }
        crate::core::transaction::ExternalChain::Optimism => {
            (pb::proto_external_chain::ChainType::Optimism as i32, 0)
        }
        crate::core::transaction::ExternalChain::Custom(id) => {
            (pb::proto_external_chain::ChainType::Custom as i32, id)
        }
    };
    let proto_chain = pb::ProtoExternalChain {
        chain_type,
        custom_id,
    };
    let proto_msg = res.message.as_ref().map(cross_domain_message_to_proto);

    pb::ProtoRelayerResult {
        chain: Some(proto_chain),
        tx_hash: res.tx_hash.clone(),
        success: res.success,
        message: proto_msg,
        receipt_proof: res.receipt_proof.clone(),
        external_state_root: res.external_state_root.to_vec(),
    }
}

/// The inverse of [`cross_domain_message_to_proto`]. The envelope arrives
/// empty because the wire does not carry it.
fn proto_to_cross_domain_message(
    p_msg: &pb::ProtoCrossDomainMessagePayload,
) -> Result<crate::cross_domain::message::CrossDomainMessage, String> {
    let msg_id_bytes =
        hex::decode(&p_msg.message_id).map_err(|e| format!("Invalid message_id hex: {e}"))?;
    let mut message_id = [0u8; 32];
    if msg_id_bytes.len() != 32 {
        return Err("message_id must be 32 bytes".into());
    }
    message_id.copy_from_slice(&msg_id_bytes);

    let correlation_id = if p_msg.correlation_id.is_empty() {
        None
    } else {
        let corr_bytes = hex::decode(&p_msg.correlation_id)
            .map_err(|e| format!("Invalid correlation_id hex: {e}"))?;
        if corr_bytes.len() != 32 {
            return Err("correlation_id must be 32 bytes".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&corr_bytes);
        Some(arr)
    };

    let src_dom = p_msg
        .source_domain
        .parse::<u32>()
        .map_err(|e| format!("Invalid source_domain: {e}"))?;
    let tgt_dom = p_msg
        .target_domain
        .parse::<u32>()
        .map_err(|e| format!("Invalid target_domain: {e}"))?;

    let payload_hash_bytes =
        hex::decode(&p_msg.payload_hash).map_err(|e| format!("Invalid payload_hash hex: {e}"))?;
    let mut payload_hash = [0u8; 32];
    if payload_hash_bytes.len() != 32 {
        return Err("payload_hash must be 32 bytes".into());
    }
    payload_hash.copy_from_slice(&payload_hash_bytes);

    let p_kind = p_msg.kind.as_ref().ok_or("Missing message kind")?;
    let kind = match pb::proto_message_kind::KindType::try_from(p_kind.kind_type) {
        Ok(pb::proto_message_kind::KindType::BridgeLock) => {
            crate::cross_domain::message::MessageKind::BridgeLock
        }
        Ok(pb::proto_message_kind::KindType::BridgeMint) => {
            crate::cross_domain::message::MessageKind::BridgeMint
        }
        Ok(pb::proto_message_kind::KindType::BridgeBurn) => {
            crate::cross_domain::message::MessageKind::BridgeBurn
        }
        Ok(pb::proto_message_kind::KindType::BridgeUnlock) => {
            crate::cross_domain::message::MessageKind::BridgeUnlock
        }
        Ok(pb::proto_message_kind::KindType::Custom) => {
            crate::cross_domain::message::MessageKind::Custom(p_kind.custom_bytes.clone())
        }
        Err(_) => return Err("Invalid cross domain message kind".into()),
    };

    Ok(crate::cross_domain::message::CrossDomainMessage {
        message_id,
        correlation_id,
        source_domain: src_dom,
        target_domain: tgt_dom,
        source_height: p_msg.source_height,
        event_index: p_msg.event_index,
        nonce: p_msg.nonce,
        sender: Address::from_hex(&p_msg.sender)
            .map_err(|e| format!("Invalid message sender: {e}"))?,
        recipient: Address::from_hex(&p_msg.recipient)
            .map_err(|e| format!("Invalid message recipient: {e}"))?,
        payload_hash,
        kind,
        sender_public_key: p_msg.sender_public_key.clone(),
        sender_signature: p_msg.sender_signature.clone(),
        expiry_height: p_msg.expiry_height,
        source_quantum_class: u8::try_from(p_msg.source_quantum_class)
            .ok()
            .and_then(crate::cross_domain::message::quantum_class_from_code)
            .ok_or("Invalid cross domain message source quantum class")?,
    })
}

fn convert_proto_to_relayer_result(
    proto: &pb::ProtoRelayerResult,
) -> Result<crate::core::transaction::RelayerExternalResult, String> {
    let chain_proto = proto
        .chain
        .as_ref()
        .ok_or("Missing external chain in RelayerResult")?;
    let chain = match pb::proto_external_chain::ChainType::try_from(chain_proto.chain_type) {
        Ok(pb::proto_external_chain::ChainType::Ethereum) => {
            crate::core::transaction::ExternalChain::Ethereum
        }
        Ok(pb::proto_external_chain::ChainType::Solana) => {
            crate::core::transaction::ExternalChain::Solana
        }
        Ok(pb::proto_external_chain::ChainType::Bitcoin) => {
            crate::core::transaction::ExternalChain::Bitcoin
        }
        Ok(pb::proto_external_chain::ChainType::Avalanche) => {
            crate::core::transaction::ExternalChain::Avalanche
        }
        Ok(pb::proto_external_chain::ChainType::Polygon) => {
            crate::core::transaction::ExternalChain::Polygon
        }
        Ok(pb::proto_external_chain::ChainType::Arbitrum) => {
            crate::core::transaction::ExternalChain::Arbitrum
        }
        Ok(pb::proto_external_chain::ChainType::Optimism) => {
            crate::core::transaction::ExternalChain::Optimism
        }
        Ok(pb::proto_external_chain::ChainType::Custom) => {
            crate::core::transaction::ExternalChain::Custom(chain_proto.custom_id)
        }
        Err(_) => return Err("Invalid external chain type".into()),
    };

    let message = proto
        .message
        .as_ref()
        .map(proto_to_cross_domain_message)
        .transpose()?;

    let mut external_state_root = [0u8; 32];
    if proto.external_state_root.len() != 32 {
        return Err("external_state_root must be 32 bytes".into());
    }
    external_state_root.copy_from_slice(&proto.external_state_root);

    Ok(crate::core::transaction::RelayerExternalResult {
        chain,
        tx_hash: proto.tx_hash.clone(),
        success: proto.success,
        message,
        receipt_proof: proto.receipt_proof.clone(),
        external_state_root,
    })
}

impl TryFrom<pb::ProtoTransaction> for Transaction {
    type Error = String;
    fn try_from(proto: pb::ProtoTransaction) -> Result<Self, Self::Error> {
        if proto.wire_version != TX_WIRE_VERSION {
            return Err(format!(
                "Unsupported transaction wire version {}, expected {TX_WIRE_VERSION}",
                proto.wire_version
            ));
        }
        let timestamp = proto
            .timestamp
            .parse::<u128>()
            .map_err(|e| format!("Invalid block timestamp string: {e}"))?;
        let signature = if proto.signature.is_empty() {
            None
        } else {
            Some(proto.signature)
        };
        let auth_claim = decode_optional_hash32(proto.auth_claim, "transaction auth_claim")?;
        if !proto.claim_refs.len().is_multiple_of(32) {
            return Err(format!(
                "Invalid claim references: {} bytes are not whole 32-byte digests",
                proto.claim_refs.len()
            ));
        }
        if proto.claim_refs.len() / 32 > crate::core::transaction::MAX_CLAIM_REFS_PER_TX {
            return Err(format!(
                "Too many claim references: {} > {}",
                proto.claim_refs.len() / 32,
                crate::core::transaction::MAX_CLAIM_REFS_PER_TX
            ));
        }
        let claim_refs: Vec<[u8; 32]> = proto.claim_refs.as_chunks::<32>().0.to_vec();
        let proofs: Vec<crate::settlement::binding_proof::ProofAttachment> =
            if proto.proofs.is_empty() {
                Vec::new()
            } else {
                use bincode::Options;
                bincode::DefaultOptions::new()
                    .with_fixint_encoding()
                    .with_limit(crate::consensus::budget::MAX_TX_BYTES as u64)
                    .deserialize(&proto.proofs)
                    .map_err(|e| format!("Invalid transaction proofs: {e}"))?
            };
        let custody_proofs: Vec<crate::bud::custody::CustodyProof> =
            if proto.custody_proofs.is_empty() {
                Vec::new()
            } else {
                use bincode::Options;
                bincode::DefaultOptions::new()
                    .with_fixint_encoding()
                    .with_limit(crate::consensus::budget::MAX_TX_BYTES as u64)
                    .deserialize(&proto.custody_proofs)
                    .map_err(|e| format!("Invalid transaction custody proofs: {e}"))?
            };
        if proofs.len() > crate::settlement::binding_proof::MAX_PROOFS_PER_TX {
            return Err(format!(
                "Too many transaction proofs: {} > {}",
                proofs.len(),
                crate::settlement::binding_proof::MAX_PROOFS_PER_TX
            ));
        }
        let tx_type_proto = pb::ProtoTransactionType::try_from(proto.tx_type)
            .map_err(|_| "Invalid transaction type in proto payload")?;

        let tx_type = match tx_type_proto {
            pb::ProtoTransactionType::Transfer => TransactionType::Transfer,
            pb::ProtoTransactionType::Stake => TransactionType::Stake,
            pb::ProtoTransactionType::Delegate
            | pb::ProtoTransactionType::Undelegate
            | pb::ProtoTransactionType::WithdrawDelegation => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Delegation(payload)) => payload,
                    _ => return Err("Missing delegation payload".into()),
                };
                if payload.validator.len() != 32 {
                    return Err("delegation validator must be 32 bytes".into());
                }
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&payload.validator);
                let validator = Address::from(bytes);
                match tx_type_proto {
                    pb::ProtoTransactionType::Delegate => TransactionType::Delegate { validator },
                    pb::ProtoTransactionType::Undelegate => {
                        TransactionType::Undelegate { validator }
                    }
                    _ => TransactionType::WithdrawDelegation { validator },
                }
            }
            pb::ProtoTransactionType::Redelegate => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Redelegate(payload)) => payload,
                    _ => return Err("Missing redelegation payload".into()),
                };
                if payload.from_validator.len() != 32 || payload.to_validator.len() != 32 {
                    return Err("redelegation validators must be 32 bytes".into());
                }
                let mut from = [0u8; 32];
                from.copy_from_slice(&payload.from_validator);
                let mut to = [0u8; 32];
                to.copy_from_slice(&payload.to_validator);
                TransactionType::Redelegate {
                    from_validator: Address::from(from),
                    to_validator: Address::from(to),
                }
            }
            pb::ProtoTransactionType::ClaimRewards => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Delegation(payload)) => payload,
                    _ => return Err("Missing reward claim payload".into()),
                };
                if payload.validator.len() != 32 {
                    return Err("reward claim validator must be 32 bytes".into());
                }
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&payload.validator);
                TransactionType::ClaimRewards {
                    validator: Address::from(bytes),
                }
            }
            pb::ProtoTransactionType::SetValidatorCommission => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::ValidatorCommission(payload)) => {
                        payload
                    }
                    _ => return Err("Missing validator commission payload".into()),
                };
                TransactionType::SetValidatorCommission {
                    commission_ppm: payload.commission_ppm,
                }
            }
            pb::ProtoTransactionType::RegisterConsensusKeys => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RegisterConsensusKeys(payload)) => {
                        payload
                    }
                    _ => return Err("Missing or mismatched RegisterConsensusKeys payload".into()),
                };
                TransactionType::RegisterConsensusKeys(
                    crate::core::transaction::ConsensusKeyRegistration {
                        scheme_id: payload.scheme_id,
                        bls_public_key: payload.bls_public_key,
                        pop_signature: payload.pop_signature,
                        lane_key: payload.lane_key,
                        hcle_commitment: <[u8; 32]>::try_from(payload.hcle_commitment.as_slice())
                            .map_err(|_| {
                            "the HCLE anchor must hold 32 bytes".to_string()
                        })?,
                        hcle_length: payload.hcle_length,
                    },
                )
            }
            pb::ProtoTransactionType::AiOperatorBond => TransactionType::AiOperatorBond,
            pb::ProtoTransactionType::AiOperatorUnbond => TransactionType::AiOperatorUnbond,
            pb::ProtoTransactionType::AiOperatorWithdraw => TransactionType::AiOperatorWithdraw,
            pb::ProtoTransactionType::Unstake => TransactionType::Unstake,
            pb::ProtoTransactionType::Vote => TransactionType::Vote,
            pb::ProtoTransactionType::ContractCall => TransactionType::ContractCall,
            pb::ProtoTransactionType::BnsCreateOffer => TransactionType::BnsCreateOffer,
            pb::ProtoTransactionType::BnsCancelOffer => TransactionType::BnsCancelOffer,
            pb::ProtoTransactionType::BnsBuyName => TransactionType::BnsBuyName,
            pb::ProtoTransactionType::BnsSetAddress => TransactionType::BnsSetAddress,
            pb::ProtoTransactionType::BnsSetPrimary => TransactionType::BnsSetPrimary,
            pb::ProtoTransactionType::BnsSetRecords => TransactionType::BnsSetRecords,
            pb::ProtoTransactionType::BnsRegister => {
                return Err("BnsRegister is retired; a name is bought through an offer".into())
            }
            pb::ProtoTransactionType::BnsSetContent => TransactionType::BnsSetContent,
            pb::ProtoTransactionType::BnsSetBudContent => {
                return Err(
                    "BnsSetBudContent is retired; BnsSetContent carries the reference".into(),
                )
            }
            pb::ProtoTransactionType::BnsRegisterSubdomain => TransactionType::BnsRegisterSubdomain,
            pb::ProtoTransactionType::BnsRemoveSubdomain => TransactionType::BnsRemoveSubdomain,
            pb::ProtoTransactionType::BnsSetSubdomainContent => {
                TransactionType::BnsSetSubdomainContent
            }
            pb::ProtoTransactionType::BnsSetStorage => TransactionType::BnsSetStorage,
            pb::ProtoTransactionType::BnsRenew => TransactionType::BnsRenew,
            pb::ProtoTransactionType::BnsTransfer => TransactionType::BnsTransfer,
            pb::ProtoTransactionType::NftMint => TransactionType::NftMint,
            pb::ProtoTransactionType::NftTransfer => TransactionType::NftTransfer,
            pb::ProtoTransactionType::NftBurn => TransactionType::NftBurn,
            pb::ProtoTransactionType::NftBoost => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::NftBoost(p)) => p,
                    _ => return Err("Missing or mismatched NftBoost payload".into()),
                };
                TransactionType::NftBoost {
                    nft_id: payload.nft_id,
                    amount: payload.amount,
                }
            }
            pb::ProtoTransactionType::NftUpdateLight => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::NftUpdateLight(p)) => p,
                    _ => return Err("Missing or mismatched NftUpdateLight payload".into()),
                };
                TransactionType::NftUpdateLight {
                    nft_id: payload.nft_id,
                    delta_mcd: payload.delta_mcd,
                }
            }
            pb::ProtoTransactionType::NftTag => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::NftTag(p)) => p,
                    _ => return Err("Missing or mismatched NftTag payload".into()),
                };
                TransactionType::NftTag {
                    nft_id: payload.nft_id,
                    tag: payload.tag,
                }
            }
            pb::ProtoTransactionType::UniversalRelay => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::UniversalRelay(p)) => p,
                    _ => return Err("Missing or mismatched UniversalRelay payload".into()),
                };
                TransactionType::UniversalRelay(convert_proto_to_ext_tx(&payload)?)
            }
            pb::ProtoTransactionType::RelayerResult => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RelayerResult(p)) => p,
                    _ => return Err("Missing or mismatched RelayerResult payload".into()),
                };
                TransactionType::RelayerResult(convert_proto_to_relayer_result(&payload)?)
            }
            pb::ProtoTransactionType::AiOfferData => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiOfferData(p)) => p,
                    _ => return Err("Missing or mismatched AiOfferData payload".into()),
                };
                TransactionType::AiOfferData {
                    cid: crate::bud::ContentId::from_canonical_bytes(&payload.cid)
                        .map_err(|e| format!("AiOfferData cid: {e}"))?,
                    price: payload.price,
                }
            }
            pb::ProtoTransactionType::AiPurchaseData => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiPurchaseData(p)) => p,
                    _ => return Err("Missing or mismatched AiPurchaseData payload".into()),
                };
                TransactionType::AiPurchaseData {
                    offer_id: payload.offer_id,
                }
            }
            pb::ProtoTransactionType::HubRegisterApp => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::HubRegisterApp(p)) => p,
                    _ => return Err("Missing or mismatched BudlumxyzRegisterApp payload".into()),
                };
                let manifest_id = if payload.manifest_id.is_empty() {
                    None
                } else {
                    Some(
                        crate::bud::ContentId::from_canonical_bytes(&payload.manifest_id)
                            .map_err(|e| format!("BudlumxyzRegisterApp manifest_id: {e}"))?,
                    )
                };
                TransactionType::BudlumxyzRegisterApp {
                    name: payload.name,
                    category: convert_proto_to_app_category(payload.category)?,
                    website_url: payload.website_url,
                    manifest_id,
                }
            }
            pb::ProtoTransactionType::HubAttestApp => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::HubAttestApp(p)) => p,
                    _ => return Err("Missing or mismatched BudlumxyzAttestApp payload".into()),
                };
                TransactionType::BudlumxyzAttestApp {
                    app_id: payload.app_id,
                }
            }
            pb::ProtoTransactionType::StateUpdate => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::StateUpdate(p)) => p,
                    _ => return Err("Missing or mismatched StateUpdate payload".into()),
                };
                if payload.state_updates.len() > crate::domain::types::MAX_STATE_UPDATES {
                    return Err(format!(
                        "StateUpdate exceeds maximum entry count ({})",
                        crate::domain::types::MAX_STATE_UPDATES
                    ));
                }
                let mut state_updates = Vec::with_capacity(payload.state_updates.len());
                for entry in payload.state_updates {
                    if entry.address.len() != 32 {
                        return Err("StateUpdate entry address must be 32 bytes".into());
                    }
                    let mut addr = [0u8; 32];
                    addr.copy_from_slice(&entry.address);
                    state_updates.push((Address(addr), entry.nonce));
                }
                TransactionType::StateUpdate {
                    domain_id: payload.domain_id,
                    domain_height: payload.domain_height,
                    state_updates,
                }
            }
            pb::ProtoTransactionType::Identity => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Identity(p)) => p,
                    _ => return Err("Missing or mismatched Identity payload".into()),
                };
                TransactionType::Identity(decode_tx_payload(&payload.data, "IdentityTx")?)
            }
            pb::ProtoTransactionType::PoaOnboarding => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PoaOnboarding(p)) => p,
                    _ => return Err("Missing or mismatched PoA onboarding payload".into()),
                };
                TransactionType::PoaOnboarding(decode_tx_payload(&payload.data, "PoA onboarding")?)
            }
            pb::ProtoTransactionType::RoleBond => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RoleBond(p)) => p,
                    _ => return Err("Missing or mismatched RoleBond payload".into()),
                };
                TransactionType::RoleBond { role: payload.role }
            }
            pb::ProtoTransactionType::BridgeBurn => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::BridgeBurn(p)) => p,
                    _ => return Err("Missing or mismatched BridgeBurn payload".into()),
                };
                TransactionType::BridgeBurn(decode_tx_payload(&payload.data, "bridge burn")?)
            }
            pb::ProtoTransactionType::Validator => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Validator(p)) => p,
                    _ => return Err("Missing or mismatched Validator payload".into()),
                };
                TransactionType::Validator(decode_validator_tx(&payload.data)?)
            }
            pb::ProtoTransactionType::Bud => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Bud(p)) => p,
                    _ => return Err("Missing or mismatched Bud payload".into()),
                };
                TransactionType::Bud(Box::new(decode_bud_tx(&payload.data)?))
            }
            pb::ProtoTransactionType::Lane => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Lane(p)) => p,
                    _ => return Err("Missing or mismatched Lane payload".into()),
                };
                TransactionType::Lane(
                    decode_bounded_bincode(&payload.data, MAX_LANE_TX_BYTES)
                        .map_err(|e| format!("Invalid lane transaction payload: {e}"))?,
                )
            }
            pb::ProtoTransactionType::AuthPolicy => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AuthPolicy(p)) => p,
                    _ => return Err("Missing or mismatched AuthPolicy payload".into()),
                };
                TransactionType::AuthPolicy(Box::new(
                    decode_bounded_bincode(&payload.data, MAX_LANE_TX_BYTES)
                        .map_err(|e| format!("Invalid policy change payload: {e}"))?,
                ))
            }
            pb::ProtoTransactionType::VerifyStark => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::VerifyStark(p)) => p,
                    _ => return Err("Missing or mismatched VerifyStark payload".into()),
                };
                TransactionType::VerifyStark(Box::new(decode_verify_stark_tx(&payload.data)?))
            }
            pb::ProtoTransactionType::CrossDomainMessage => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::CrossDomainMessage(p)) => p,
                    _ => return Err("Missing or mismatched CrossDomainMessage payload".into()),
                };
                TransactionType::CrossDomainMessage(decode_tx_payload(
                    &payload.data,
                    "cross-domain message",
                )?)
            }
            pb::ProtoTransactionType::RelayCrossDomainMessage => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RelayCrossDomainMessage(p)) => p,
                    _ => return Err("Missing or mismatched RelayCrossDomainMessage payload".into()),
                };
                TransactionType::RelayCrossDomainMessage(proto_to_cross_domain_message(&payload)?)
            }
            pb::ProtoTransactionType::RoleUnbond => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RoleUnbond(p)) => p,
                    _ => return Err("Missing or mismatched RoleUnbond payload".into()),
                };
                TransactionType::RoleUnbond { role: payload.role }
            }
            pb::ProtoTransactionType::CanaryCommit => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::CanaryCommit(p)) => p,
                    _ => return Err("Missing or mismatched CanaryCommit payload".into()),
                };
                let commitment = <[u8; 32]>::try_from(payload.commitment.as_slice())
                    .map_err(|_| "CanaryCommit commitment is not 32 bytes".to_string())?;
                TransactionType::CanaryCommit { commitment }
            }
            pb::ProtoTransactionType::RegisterHcle => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RegisterHcle(p)) => p,
                    _ => return Err("Missing or mismatched RegisterHcle payload".into()),
                };
                let commitment = <[u8; 32]>::try_from(payload.commitment.as_slice())
                    .map_err(|_| "RegisterHCLE commitment is not 32 bytes".to_string())?;
                TransactionType::RegisterHcle {
                    commitment,
                    length: payload.length,
                }
            }
            pb::ProtoTransactionType::CanaryReveal => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::CanaryReveal(p)) => p,
                    _ => return Err("Missing or mismatched CanaryReveal payload".into()),
                };
                let canary = u8::try_from(payload.canary)
                    .map_err(|_| "CanaryReveal puzzle code is not a byte".to_string())?;
                TransactionType::CanaryReveal {
                    canary,
                    proof: payload.proof,
                }
            }
            pb::ProtoTransactionType::RoleWithdraw => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::RoleWithdraw(p)) => p,
                    _ => return Err("Missing or mismatched RoleWithdraw payload".into()),
                };
                TransactionType::RoleWithdraw { role: payload.role }
            }
            pb::ProtoTransactionType::Vault => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Vault(p)) => p,
                    _ => return Err("Missing or mismatched Vault payload".into()),
                };
                TransactionType::Vault(decode_tx_payload(&payload.data, "VaultTx")?)
            }
            pb::ProtoTransactionType::ExternalDomain => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::ExternalDomain(p)) => p,
                    _ => return Err("Missing or mismatched ExternalDomain payload".into()),
                };
                TransactionType::ExternalDomain(decode_tx_payload(
                    &payload.data,
                    "ExternalDomainTx",
                )?)
            }
            pb::ProtoTransactionType::Settlement => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Settlement(p)) => p,
                    _ => return Err("Missing or mismatched Settlement payload".into()),
                };
                TransactionType::Settlement(decode_tx_payload(&payload.data, "SettlementTx")?)
            }
            pb::ProtoTransactionType::Bridge => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::Bridge(p)) => p,
                    _ => return Err("Missing or mismatched Bridge payload".into()),
                };
                TransactionType::Bridge(decode_tx_payload(&payload.data, "BridgeTx")?)
            }
            pb::ProtoTransactionType::AiModelRegister => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiModelRegister(p)) => p,
                    _ => return Err("Missing or mismatched AiModelRegister payload".into()),
                };
                if payload.model_id.len() != 32 || payload.model_hash.len() != 32 {
                    return Err("AiModelRegister model_id and model_hash must be 32 bytes".into());
                }
                let mut mid = [0u8; 32];
                mid.copy_from_slice(&payload.model_id);
                let mut mhash = [0u8; 32];
                mhash.copy_from_slice(&payload.model_hash);
                TransactionType::AiModelRegister(crate::ai::types::AiModelSpec {
                    model_id: crate::ai::types::AiModelId(mid),
                    model_hash: mhash,
                    owner: Address::from_hex(&payload.owner)
                        .map_err(|e| format!("Invalid owner address: {e}"))?,
                    min_verifier_count: payload.min_verifier_count,
                    agreement_threshold: payload.agreement_threshold,
                    max_input_ref_bytes: payload.max_input_ref_bytes,
                    max_output_ref_bytes: payload.max_output_ref_bytes,
                    request_deadline_blocks: payload.request_deadline_blocks,
                    result_deadline_blocks: payload.result_deadline_blocks,
                    version: payload.version,
                    active: payload.active,
                    execution_weights_digest: if payload.execution_weights_digest.is_empty() {
                        None
                    } else {
                        if payload.execution_weights_digest.len() != 32 {
                            return Err(
                                "AiModelRegister execution_weights_digest must be 32 bytes".into(),
                            );
                        }
                        let mut d = [0u8; 32];
                        d.copy_from_slice(&payload.execution_weights_digest);
                        Some(d)
                    },
                    require_execution_proof: payload.require_execution_proof,
                    execution_program_hash: decode_optional_hash32(
                        payload.execution_program_hash,
                        "AiModelRegister execution_program_hash",
                    )?,
                    execution_class: u8::try_from(payload.execution_class)
                        .map_err(|_| "AiModelRegister execution_class exceeds u8".to_string())?,
                    execution_dims: if payload.execution_dims.is_empty() {
                        None
                    } else {
                        const MAX_PROTO_EXECUTION_DIMS: usize = 64;
                        if payload.execution_dims.len() > MAX_PROTO_EXECUTION_DIMS {
                            return Err(format!(
                                "AiModelRegister execution_dims exceeds {MAX_PROTO_EXECUTION_DIMS}"
                            ));
                        }
                        let mut dims = Vec::with_capacity(payload.execution_dims.len());
                        for d in &payload.execution_dims {
                            dims.push(u16::try_from(*d).map_err(|_| {
                                "AiModelRegister execution_dims entry exceeds u16".to_string()
                            })?);
                        }
                        Some(dims)
                    },
                    modalities: crate::ai_inference::perception::ModalitySet::from_bits(
                        payload.modality_bits,
                    ),
                })
            }
            pb::ProtoTransactionType::AiInferenceRequest => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiInferenceRequest(p)) => p,
                    _ => return Err("Missing or mismatched AiInferenceRequest payload".into()),
                };
                if payload.request_id.len() != 32
                    || payload.model_id.len() != 32
                    || payload.input_commitment.len() != 32
                {
                    return Err("AiInferenceRequest ids and commitment must be 32 bytes".into());
                }
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&payload.request_id);
                let mut mid = [0u8; 32];
                mid.copy_from_slice(&payload.model_id);
                let mut icom = [0u8; 32];
                icom.copy_from_slice(&payload.input_commitment);
                let callback = if payload.callback.is_empty() {
                    None
                } else {
                    Some(
                        Address::from_hex(&payload.callback)
                            .map_err(|e| format!("Invalid callback address: {e}"))?,
                    )
                };
                TransactionType::AiInferenceRequest(crate::ai::types::AiInferenceRequest {
                    request_id: crate::ai::types::AiRequestId(rid),
                    requester: Address::from_hex(&payload.requester)
                        .map_err(|e| format!("Invalid requester address: {e}"))?,
                    model_id: crate::ai::types::AiModelId(mid),
                    input_commitment: icom,
                    input_ref: crate::ai::types::BoundedBytes::try_new(payload.input_ref)?,
                    max_fee: payload.max_fee,
                    callback,
                    submitted_at_block: payload.submitted_at_block,
                    deadline_block: payload.deadline_block,
                    // A peer that predates the field sends 0. Reading that as
                    // the baseline is what those requests meant, and it is the
                    // same reading `#[serde(default)]` gives a stored one. Any
                    // other value has to be a tier the range accepts, so a
                    // peer cannot smuggle a 20x request past the check by
                    // putting it on the wire.
                    effort: if payload.effort_tenths == 0 {
                        crate::ai_inference::effort::EffortTier::default()
                    } else {
                        let tenths = u16::try_from(payload.effort_tenths)
                            .map_err(|_| "effort tier does not fit in u16".to_string())?;
                        crate::ai_inference::effort::EffortTier::from_tenths(tenths)?
                    },
                    perception: match payload.perception {
                        Some(p) => {
                            let asset_id = <[u8; 32]>::try_from(p.asset_id.as_slice())
                                .map_err(|_| "perception asset_id must be 32 bytes".to_string())?;
                            let content_id =
                                crate::bud::ContentId::from_canonical_bytes(&p.content_id)
                                    .map_err(|e| format!("perception content_id: {e}"))?;
                            let kind = crate::ai_inference::perception::PerceptionKind::from_tag(
                                u8::try_from(p.kind_tag).map_err(|_| {
                                    "perception kind tag does not fit in u8".to_string()
                                })?,
                            )
                            .ok_or_else(|| {
                                format!("unknown perception kind tag: {}", p.kind_tag)
                            })?;
                            Some(crate::ai_inference::perception::PerceptionRequest {
                                asset_id: crate::data_market::AssetId(asset_id),
                                content_id,
                                kind,
                                declared_units: p.declared_units,
                            })
                        }
                        None => None,
                    },
                })
            }
            pb::ProtoTransactionType::AiInferenceResult => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiInferenceResult(p)) => p,
                    _ => return Err("Missing or mismatched AiInferenceResult payload".into()),
                };
                if payload.request_id.len() != 32 || payload.output_commitment.len() != 32 {
                    return Err(
                        "AiInferenceResult request_id and output_commitment must be 32 bytes"
                            .into(),
                    );
                }
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&payload.request_id);
                let mut ocom = [0u8; 32];
                ocom.copy_from_slice(&payload.output_commitment);
                TransactionType::AiInferenceResult(crate::ai::types::AiInferenceResult {
                    request_id: crate::ai::types::AiRequestId(rid),
                    verifier: Address::from_hex(&payload.verifier)
                        .map_err(|e| format!("Invalid verifier address: {e}"))?,
                    output_commitment: ocom,
                    output_ref: crate::ai::types::BoundedBytes::try_new(payload.output_ref)?,
                    result_nonce: payload.result_nonce,
                    signature: payload.signature,
                    submitted_at_block: payload.submitted_at_block,
                })
            }
            pb::ProtoTransactionType::AiFeeReclaim => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiFeeReclaim(p)) => p,
                    _ => return Err("Missing or mismatched AiFeeReclaim payload".into()),
                };
                if payload.request_id.len() != 32 {
                    return Err("AiFeeReclaim request_id must be 32 bytes".into());
                }
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&payload.request_id);
                TransactionType::AiFeeReclaim(crate::ai::types::AiRequestId(rid))
            }
            pb::ProtoTransactionType::AiModelDeactivate => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiModelDeactivate(p)) => p,
                    _ => return Err("Missing or mismatched AiModelDeactivate payload".into()),
                };
                if payload.model_id.len() != 32 {
                    return Err("AiModelDeactivate model_id must be 32 bytes".into());
                }
                let mut mid = [0u8; 32];
                mid.copy_from_slice(&payload.model_id);
                TransactionType::AiModelDeactivate(crate::ai::types::AiModelId(mid))
            }
            pb::ProtoTransactionType::AiModelReactivate => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiModelReactivate(p)) => p,
                    _ => return Err("Missing or mismatched AiModelReactivate payload".into()),
                };
                if payload.model_id.len() != 32 {
                    return Err("AiModelReactivate model_id must be 32 bytes".into());
                }
                let mut mid = [0u8; 32];
                mid.copy_from_slice(&payload.model_id);
                TransactionType::AiModelReactivate(crate::ai::types::AiModelId(mid))
            }
            pb::ProtoTransactionType::AiRequestCancel => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiRequestCancel(p)) => p,
                    _ => return Err("Missing or mismatched AiRequestCancel payload".into()),
                };
                if payload.request_id.len() != 32 {
                    return Err("AiRequestCancel request_id must be 32 bytes".into());
                }
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&payload.request_id);
                TransactionType::AiRequestCancel(crate::ai::types::AiRequestId(rid))
            }
            pb::ProtoTransactionType::AiDisputeSlash => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiDisputeSlash(p)) => p,
                    _ => return Err("Missing or mismatched AiDisputeSlash payload".into()),
                };
                if payload.request_id.len() != 32 {
                    return Err("AiDisputeSlash request_id must be 32 bytes".into());
                }
                if payload.verifier.len() != 32 {
                    return Err("AiDisputeSlash verifier must be 32 bytes".into());
                }
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&payload.request_id);
                let mut vid = [0u8; 32];
                vid.copy_from_slice(&payload.verifier);
                TransactionType::AiDisputeSlash {
                    request_id: crate::ai::types::AiRequestId(rid),
                    verifier: crate::core::address::Address::from(vid),
                }
            }
            // AiAgentPayment variants now have dedicated proto types.
            pb::ProtoTransactionType::AiAgentPayment => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiAgentPayment(p)) => p,
                    _ => return Err("Missing or mismatched AiAgentPayment payload".into()),
                };
                if payload.payment_id.len() != 32 {
                    return Err("AiAgentPayment payment_id must be 32 bytes".into());
                }
                if payload.from_agent.len() != 32 {
                    return Err("AiAgentPayment from_agent must be 32 bytes".into());
                }
                if payload.to_agent.len() != 32 {
                    return Err("AiAgentPayment to_agent must be 32 bytes".into());
                }
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&payload.payment_id);
                let mut from_b = [0u8; 32];
                from_b.copy_from_slice(&payload.from_agent);
                let mut to_b = [0u8; 32];
                to_b.copy_from_slice(&payload.to_agent);
                let request_id = if payload.request_id.is_empty() {
                    None
                } else if payload.request_id.len() == 32 {
                    let mut rid = [0u8; 32];
                    rid.copy_from_slice(&payload.request_id);
                    Some(crate::ai::types::AiRequestId(rid))
                } else {
                    return Err("AiAgentPayment request_id must be empty or 32 bytes".into());
                };
                TransactionType::AiAgentPayment(crate::ai::types::AiAgentPayment {
                    payment_id: pid,
                    from_agent: crate::core::address::Address::from(from_b),
                    to_agent: crate::core::address::Address::from(to_b),
                    amount: payload.amount,
                    request_id,
                    require_proof: payload.require_proof,
                    submitted_at_block: payload.submitted_at_block,
                    expiry_block: payload.expiry_block,
                })
            }
            pb::ProtoTransactionType::AiAgentPaymentRelease => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiAgentPaymentRelease(p)) => p,
                    _ => return Err("Missing or mismatched AiAgentPaymentRelease payload".into()),
                };
                if payload.payment_id.len() != 32 {
                    return Err("AiAgentPaymentRelease payment_id must be 32 bytes".into());
                }
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&payload.payment_id);
                TransactionType::AiAgentPaymentRelease(pid)
            }
            pb::ProtoTransactionType::AiAgentPaymentReclaim => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiAgentPaymentReclaim(p)) => p,
                    _ => return Err("Missing or mismatched AiAgentPaymentReclaim payload".into()),
                };
                if payload.payment_id.len() != 32 {
                    return Err("AiAgentPaymentReclaim payment_id must be 32 bytes".into());
                }
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&payload.payment_id);
                TransactionType::AiAgentPaymentReclaim(pid)
            }
            pb::ProtoTransactionType::PollenRegisterDataAsset => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PollenRegisterDataAsset(p)) => p,
                    _ => return Err("Missing or mismatched PollenRegisterDataAsset payload".into()),
                };
                TransactionType::PollenRegisterDataAsset(decode_tx_payload(
                    &payload.data,
                    "DataAsset",
                )?)
            }
            pb::ProtoTransactionType::PollenAuthorizeSale => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PollenAuthorizeSale(p)) => p,
                    _ => return Err("Missing or mismatched PollenAuthorizeSale payload".into()),
                };
                TransactionType::PollenAuthorizeSale(decode_tx_payload(
                    &payload.data,
                    "SaleAuthorization",
                )?)
            }
            pb::ProtoTransactionType::PollenGrantAccess => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PollenGrantAccess(p)) => p,
                    _ => return Err("Missing or mismatched PollenGrantAccess payload".into()),
                };
                TransactionType::PollenGrantAccess(decode_tx_payload(&payload.data, "AccessGrant")?)
            }
            pb::ProtoTransactionType::PollenRevokeGrant => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PollenRevokeGrant(p)) => p,
                    _ => return Err("Missing or mismatched PollenRevokeGrant payload".into()),
                };
                if payload.id.len() != 32 {
                    return Err("PollenRevokeGrant id must be 32 bytes".into());
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&payload.id);
                TransactionType::PollenRevokeGrant(crate::data_market::AssetId(id))
            }
            pb::ProtoTransactionType::PollenRevokeDataAsset => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PollenRevokeDataAsset(p)) => p,
                    _ => return Err("Missing or mismatched PollenRevokeDataAsset payload".into()),
                };
                if payload.id.len() != 32 {
                    return Err("PollenRevokeDataAsset id must be 32 bytes".into());
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&payload.id);
                TransactionType::PollenRevokeDataAsset(crate::data_market::AssetId(id))
            }
            pb::ProtoTransactionType::PrivateTransferSubmit => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PrivateTransferSubmit(p)) => p,
                    _ => return Err("Missing PrivateTransferSubmit payload".into()),
                };
                fn to32(v: &[u8], what: &str) -> Result<[u8; 32], String> {
                    if v.len() != 32 {
                        return Err(format!("{what} must be 32 bytes"));
                    }
                    let mut a = [0u8; 32];
                    a.copy_from_slice(v);
                    Ok(a)
                }
                let spent: Result<Vec<_>, _> = payload
                    .spent_commitments
                    .iter()
                    .map(|c| to32(c, "spent"))
                    .collect();
                let nulls: Result<Vec<_>, _> = payload
                    .nullifiers
                    .iter()
                    .map(|c| to32(c, "nullifier"))
                    .collect();
                let outs: Result<Vec<_>, _> = payload
                    .output_commitments
                    .iter()
                    .map(|c| to32(c, "output"))
                    .collect();
                let proofs: Result<Vec<_>, _> = payload
                    .nullifier_proofs
                    .iter()
                    .map(|c| to32(c, "proof"))
                    .collect();
                let proof_bundle = if payload.proof_bundle.is_empty() {
                    None
                } else {
                    Some(decode_tx_payload(
                        &payload.proof_bundle,
                        "private transfer bundle",
                    )?)
                };
                TransactionType::PrivateTransferSubmit(Box::new(
                    crate::privacy::PrivateTransferSubmit {
                        spent_commitments: spent?,
                        nullifiers: nulls?,
                        output_commitments: outs?,
                        nullifier_proofs: proofs?,
                        authorization_sig: payload.authorization_sig,
                        public_digest: to32(&payload.public_digest, "digest")?,
                        proof_bundle,
                    },
                ))
            }
            pb::ProtoTransactionType::PrivacyNoteInsert => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::PrivacyNoteInsert(p)) => p,
                    _ => return Err("Missing PrivacyNoteInsert payload".into()),
                };
                if payload.commitment.len() != 32 {
                    return Err("commitment must be 32 bytes".into());
                }
                let mut c = [0u8; 32];
                c.copy_from_slice(&payload.commitment);
                TransactionType::PrivacyNoteInsert(c)
            }
            pb::ProtoTransactionType::AiAttachExecutionProof => {
                let payload = match proto.type_payload {
                    Some(pb::proto_transaction::TypePayload::AiAttachExecutionProof(p)) => p,
                    _ => return Err("Missing AiAttachExecutionProof payload".into()),
                };
                fn to32(v: &[u8], what: &str) -> Result<[u8; 32], String> {
                    if v.len() != 32 {
                        return Err(format!("{what} must be 32 bytes"));
                    }
                    let mut a = [0u8; 32];
                    a.copy_from_slice(v);
                    Ok(a)
                }
                TransactionType::AiAttachExecutionProof {
                    request_id: crate::ai::types::AiRequestId(to32(&payload.request_id, "rid")?),
                    proof: crate::ai::types::AiExecutionProof {
                        model_id: crate::ai::types::AiModelId(to32(&payload.model_id, "mid")?),
                        input_commitment: to32(&payload.input_commitment, "in")?,
                        output_commitment: to32(&payload.output_commitment, "out")?,
                        program_hash: to32(&payload.program_hash, "ph")?,
                        proof_bytes: payload.proof_bytes,
                        steps: payload.steps,
                        gas_used: payload.gas_used,
                        weights_digest: if payload.weights_digest.is_empty() {
                            None
                        } else {
                            Some(to32(&payload.weights_digest, "weights_digest")?)
                        },
                        public_inputs: match payload.public_inputs {
                            None => None,
                            Some(pi) => Some(crate::ai::types::AiExecutionPublicInputs {
                                chain_id: pi.chain_id,
                                program_hash: to32(&pi.program_hash, "pi.program_hash")?,
                                initial_state_root: to32(
                                    &pi.initial_state_root,
                                    "pi.initial_state_root",
                                )?,
                                final_state_root: to32(
                                    &pi.final_state_root,
                                    "pi.final_state_root",
                                )?,
                                sender: pi.sender,
                                nonce: pi.nonce,
                                block_height: pi.block_height,
                                memory_words: pi.memory_words,
                                gas_limit: pi.gas_limit,
                                gas_used: pi.gas_used,
                                exit_code: pi.exit_code,
                                trace_len: pi.trace_len,
                                event_digest: to32(&pi.event_digest, "pi.event_digest")?,
                                state_writes_digest: to32(
                                    &pi.state_writes_digest,
                                    "pi.state_writes_digest",
                                )?,
                            }),
                        },
                        model_weights: payload.model_weights.map(|w| {
                            crate::ai::types::AiExecutionWeights {
                                weights: w.weights,
                                biases: w.biases,
                            }
                        }),
                    },
                }
            }
        };

        Ok(Self {
            from: Address::from_hex(&proto.from)
                .map_err(|e| format!("Invalid from address: {e}"))?,
            to: Address::from_hex(&proto.to).map_err(|e| format!("Invalid to address: {e}"))?,
            amount: proto.amount,
            fee: proto.fee,
            max_fee: proto.max_fee,
            priority_fee: proto.priority_fee,
            nonce: proto.nonce,
            data: proto.data,
            timestamp,
            hash: proto.hash,
            signature,
            signer_public_key: proto.signer_public_key,
            authorization: match proto.authorization {
                Some(auth) => {
                    let (max_owners, max_sigs) = (
                        crate::core::transaction::MAX_V6_THRESHOLD_OWNERS,
                        crate::core::transaction::MAX_V6_THRESHOLD_OWNERS,
                    );
                    if auth.owners.len() > max_owners {
                        return Err(format!(
                            "authorization carries {} owners; maximum is {max_owners}",
                            auth.owners.len()
                        ));
                    }
                    if auth.signatures.len() > max_sigs {
                        return Err(format!(
                            "authorization carries {} signatures; maximum is {max_sigs}",
                            auth.signatures.len()
                        ));
                    }
                    Some(crate::core::transaction::MultisigAuthorizationV6 {
                        scheme_id: auth.scheme_id,
                        owners: auth.owners,
                        threshold: auth.threshold,
                        signatures: auth
                            .signatures
                            .into_iter()
                            .map(|s| (s.public_key, s.signature))
                            .collect(),
                    })
                }
                None => None,
            },
            chain_id: proto.chain_id,
            signature_version: proto.signature_version,
            tx_type,
            auth_claim,
            claim_refs,
            proofs,
            custody_proofs,
        })
    }
}

impl From<&SlashingEvidence> for pb::ProtoSlashingEvidence {
    fn from(ev: &SlashingEvidence) -> Self {
        Self {
            header1: Some(pb::ProtoBlockHeader::from(&ev.header1)),
            header2: Some(pb::ProtoBlockHeader::from(&ev.header2)),
            signature1: ev.signature1.clone(),
            signature2: ev.signature2.clone(),
        }
    }
}

impl TryFrom<pb::ProtoSlashingEvidence> for SlashingEvidence {
    type Error = String;
    fn try_from(proto: pb::ProtoSlashingEvidence) -> Result<Self, Self::Error> {
        let header1 = proto.header1.ok_or("Missing header1 in proto evidence")?;
        let header2 = proto.header2.ok_or("Missing header2 in proto evidence")?;
        Ok(Self {
            header1: BlockHeader::try_from(header1)?,
            header2: BlockHeader::try_from(header2)?,
            signature1: proto.signature1,
            signature2: proto.signature2,
        })
    }
}

impl From<&BlockHeader> for pb::ProtoBlockHeader {
    fn from(header: &BlockHeader) -> Self {
        Self {
            index: header.index,
            timestamp: header.timestamp.to_string(),
            previous_hash: header.previous_hash.clone(),
            hash: header.hash.clone(),
            producer: header.producer.map(|p| p.to_string()).unwrap_or_default(),
            chain_id: header.chain_id,
            state_root: header.state_root.clone(),
            tx_root: header.tx_root.clone(),
            slashing_evidence: header
                .slashing_evidence
                .as_ref()
                .unwrap_or(&vec![])
                .iter()
                .map(pb::ProtoSlashingEvidence::from)
                .collect(),
            nonce: header.nonce,
            epoch: header.epoch,
            slot: header.slot,
            domain_digest: header.domain_digest.clone(),
            domain_witness: header.domain_witness.clone(),
            hcle_reveal: header.hcle_reveal.to_vec(),
            validator_set_hash: header.validator_set_hash.clone(),
            shards_root: header.shards_root.map(Vec::from).unwrap_or_default(),
            lock_fields: encode_lock_fields(LockFieldsRef {
                proposal_commit: &header.proposal_commit,
                parent_lock_hash: &header.parent_lock_hash,
                ladder_index: header.ladder_index,
                ladder_value: &header.ladder_value,
                lane_flags: header.lane_flags,
                hub_echo: &header.hub_echo,
                next_validator_set_hash: &header.next_validator_set_hash,
                next_lane_set_root: &header.next_lane_set_root,
            }),
            witness_root: header.witness_root.map(Vec::from).unwrap_or_default(),
            annex_root: header.annex_root.map(Vec::from).unwrap_or_default(),
            seat_participation: encode_seat_participation(&header.seat_participation),
            frame_hash: header.frame_hash.map(Vec::from).unwrap_or_default(),
            lanes: header.lanes.map(|l| l.bytes()).unwrap_or_default(),
            ldf_certificate_digest: header
                .ldf_certificate_digest
                .map(Vec::from)
                .unwrap_or_default(),
            seal: header.seal.clone(),
            slashing_reports: header
                .slashing_reports
                .as_ref()
                .map(|rs| {
                    rs.iter()
                        .filter_map(|r| bincode::serialize(r).ok())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

impl TryFrom<pb::ProtoBlockHeader> for BlockHeader {
    type Error = String;
    fn try_from(proto: pb::ProtoBlockHeader) -> Result<Self, Self::Error> {
        let timestamp = proto
            .timestamp
            .parse::<u128>()
            .map_err(|e| format!("Invalid block header timestamp string: {e}"))?;
        let producer = if proto.producer.is_empty() {
            None
        } else {
            Some(
                Address::from_hex(&proto.producer)
                    .map_err(|e| format!("Invalid producer address: {e}"))?,
            )
        };
        if proto.slashing_evidence.len() > 64 {
            return Err("Too many slashing evidence entries in block header".into());
        }
        let mut evidence = Vec::new();
        for ev in proto.slashing_evidence {
            evidence.push(SlashingEvidence::try_from(ev)?);
        }
        let slashing_evidence = if evidence.is_empty() {
            None
        } else {
            Some(evidence)
        };
        let mut reports = Vec::new();
        if proto.slashing_reports.len() > 64 {
            return Err("Too many slashing reports in block header".into());
        }
        for raw_report in proto.slashing_reports {
            if raw_report.len() > MAX_SLASHING_REPORT_BYTES {
                return Err("Slashing report entry exceeds size limit".into());
            }
            let r: crate::registry::evidence::SlashingReport =
                decode_tx_payload(&raw_report, "slashing report")?;
            reports.push(r);
        }
        let slashing_reports = if reports.is_empty() {
            None
        } else {
            Some(reports)
        };
        let lock = decode_lock_fields(proto.lock_fields, "block header")?;
        Ok(Self {
            index: proto.index,
            timestamp,
            previous_hash: proto.previous_hash,
            hash: proto.hash,
            producer,
            seal: proto.seal,
            chain_id: proto.chain_id,
            state_root: proto.state_root,
            tx_root: proto.tx_root,
            slashing_evidence,
            slashing_reports,
            nonce: proto.nonce,
            epoch: proto.epoch,
            slot: proto.slot,
            domain_digest: proto.domain_digest,
            domain_witness: proto.domain_witness,
            hcle_reveal: decode_hash32_or_zero(proto.hcle_reveal, "hcle_reveal")?,
            validator_set_hash: proto.validator_set_hash,
            shards_root: decode_optional_hash32(proto.shards_root, "block header shards_root")?,
            proposal_commit: lock.proposal_commit,
            parent_lock_hash: lock.parent_lock_hash,
            ladder_index: lock.ladder_index,
            ladder_value: lock.ladder_value,
            lane_flags: lock.lane_flags,
            hub_echo: lock.hub_echo,
            next_validator_set_hash: lock.next_validator_set_hash,
            next_lane_set_root: lock.next_lane_set_root,
            witness_root: decode_optional_hash32(proto.witness_root, "block header witness_root")?,
            annex_root: decode_optional_hash32(proto.annex_root, "block header annex_root")?,
            seat_participation: decode_seat_participation(
                proto.seat_participation,
                "block header seat_participation",
            )?,
            frame_hash: decode_optional_hash32(proto.frame_hash, "block header frame_hash")?,
            ldf_certificate_digest: decode_optional_hash32(
                proto.ldf_certificate_digest,
                "block header ldf_certificate_digest",
            )?,
            lanes: decode_lane_roots(&proto.lanes)?,
        })
    }
}

/// The roots of a block's lanes; empty bytes before the lanes open.
fn decode_lane_roots(bytes: &[u8]) -> Result<Option<crate::bud::lane::LaneRoots>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    crate::bud::lane::LaneRoots::read(bytes)
        .map(Some)
        .ok_or_else(|| "Invalid block lanes: not four roots".into())
}

impl From<&Block> for pb::ProtoBlock {
    fn from(block: &Block) -> Self {
        Self {
            index: block.index,
            timestamp: block.timestamp.to_string(),
            previous_hash: block.previous_hash.clone(),
            hash: block.hash.clone(),
            transactions: block
                .transactions
                .iter()
                .map(pb::ProtoTransaction::from)
                .collect(),
            nonce: block.nonce,
            producer: block.producer.map(|p| p.to_string()).unwrap_or_default(),
            signature: block.signature.clone().unwrap_or_default(),
            chain_id: block.chain_id,
            slashing_evidence: block
                .slashing_evidence
                .as_ref()
                .unwrap_or(&vec![])
                .iter()
                .map(pb::ProtoSlashingEvidence::from)
                .collect(),
            state_root: block.state_root.clone(),
            tx_root: block.tx_root.clone(),
            epoch: block.epoch,
            slot: block.slot,
            domain_digest: block.domain_digest.clone(),
            domain_witness: block.domain_witness.clone(),
            hcle_reveal: block.hcle_reveal.to_vec(),
            validator_set_hash: block.validator_set_hash.clone(),
            shards_root: block.shards_root.map(Vec::from).unwrap_or_default(),
            lock_fields: encode_lock_fields(LockFieldsRef {
                proposal_commit: &block.proposal_commit,
                parent_lock_hash: &block.parent_lock_hash,
                ladder_index: block.ladder_index,
                ladder_value: &block.ladder_value,
                lane_flags: block.lane_flags,
                hub_echo: &block.hub_echo,
                next_validator_set_hash: &block.next_validator_set_hash,
                next_lane_set_root: &block.next_lane_set_root,
            }),
            parent_lock: block
                .parent_lock
                .as_ref()
                .and_then(|l| bincode::serialize(l).ok())
                .unwrap_or_default(),
            witness_root: block.witness_root.map(Vec::from).unwrap_or_default(),
            annex_root: block.annex_root.map(Vec::from).unwrap_or_default(),
            seat_participation: encode_seat_participation(&block.seat_participation),
            frame_hash: block.frame_hash.map(Vec::from).unwrap_or_default(),
            lanes: block.lanes.map(|l| l.bytes()).unwrap_or_default(),
            lane_section: block
                .lane_section
                .as_ref()
                .map(crate::bud::lane::LaneSection::to_wire)
                .unwrap_or_default(),
            ldf_certificate_digest: block
                .ldf_certificate_digest
                .map(Vec::from)
                .unwrap_or_default(),
            ldf_certificate: block
                .ldf_certificate
                .as_ref()
                .and_then(|c| c.to_wire().ok())
                .unwrap_or_default(),
            claim_frame: block
                .claim_frame
                .as_ref()
                .map(crate::aggregation::frame::ClaimFrame::encode)
                .unwrap_or_default(),
            seal: block.seal.clone(),
            slashing_reports: block
                .slashing_reports
                .as_ref()
                .map(|rs| {
                    rs.iter()
                        .filter_map(|r| bincode::serialize(r).ok())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

impl TryFrom<pb::ProtoBlock> for Block {
    type Error = String;
    fn try_from(proto: pb::ProtoBlock) -> Result<Self, Self::Error> {
        let timestamp = proto
            .timestamp
            .parse::<u128>()
            .map_err(|e| format!("Invalid block timestamp string: {e}"))?;
        let producer = if proto.producer.is_empty() {
            None
        } else {
            Some(
                Address::from_hex(&proto.producer)
                    .map_err(|e| format!("Invalid producer address: {e}"))?,
            )
        };
        let signature = if proto.signature.is_empty() {
            None
        } else {
            Some(proto.signature)
        };

        if proto.slashing_evidence.len() > 64 {
            return Err("Too many slashing evidence entries in block".into());
        }
        let mut evidence = Vec::new();
        for ev in proto.slashing_evidence {
            evidence.push(SlashingEvidence::try_from(ev)?);
        }
        let slashing_evidence = if evidence.is_empty() {
            None
        } else {
            Some(evidence)
        };
        let mut reports = Vec::new();
        if proto.slashing_reports.len() > 64 {
            return Err("Too many slashing reports in block".into());
        }
        for raw_report in proto.slashing_reports {
            if raw_report.len() > MAX_SLASHING_REPORT_BYTES {
                return Err("Slashing report entry exceeds size limit".into());
            }
            let r: crate::registry::evidence::SlashingReport =
                decode_tx_payload(&raw_report, "slashing report")?;
            reports.push(r);
        }
        let slashing_reports = if reports.is_empty() {
            None
        } else {
            Some(reports)
        };

        if proto.transactions.len() > crate::consensus::MAX_TRANSACTIONS_PER_BLOCK {
            return Err("Too many transactions in block".into());
        }
        let mut transactions = Vec::with_capacity(proto.transactions.len());
        for t in proto.transactions {
            transactions.push(Transaction::try_from(t)?);
        }
        let lock = decode_lock_fields(proto.lock_fields, "block")?;
        let parent_lock = if proto.parent_lock.is_empty() {
            None
        } else {
            Some(
                decode_bounded_bincode::<crate::consensus::ldf::lock::BlockLock>(
                    &proto.parent_lock,
                    MAX_BLOCK_LOCK_BYTES,
                )
                .map_err(|e| format!("Invalid block parent_lock: {e}"))?,
            )
        };
        let ldf_certificate = if proto.ldf_certificate.is_empty() {
            None
        } else {
            Some(Box::new(
                crate::consensus::ldf::certificate::LdfCertificate::from_wire(
                    &proto.ldf_certificate,
                    MAX_BLOCK_LDF_MEMBERS,
                )
                .map_err(|e| format!("Invalid block ldf_certificate: {e}"))?,
            ))
        };

        Ok(Self {
            index: proto.index,
            timestamp,
            previous_hash: proto.previous_hash,
            hash: proto.hash,
            transactions,
            nonce: proto.nonce,
            producer,
            signature,
            seal: proto.seal,
            chain_id: proto.chain_id,
            slashing_evidence,
            slashing_reports,
            state_root: proto.state_root,
            tx_root: proto.tx_root,
            epoch: proto.epoch,
            slot: proto.slot,
            domain_digest: proto.domain_digest,
            domain_witness: proto.domain_witness,
            hcle_reveal: decode_hash32_or_zero(proto.hcle_reveal, "hcle_reveal")?,
            validator_set_hash: proto.validator_set_hash,
            shards_root: decode_optional_hash32(proto.shards_root, "block shards_root")?,
            proposal_commit: lock.proposal_commit,
            parent_lock_hash: lock.parent_lock_hash,
            ladder_index: lock.ladder_index,
            ladder_value: lock.ladder_value,
            lane_flags: lock.lane_flags,
            hub_echo: lock.hub_echo,
            next_validator_set_hash: lock.next_validator_set_hash,
            next_lane_set_root: lock.next_lane_set_root,
            parent_lock,
            witness_root: decode_optional_hash32(proto.witness_root, "block witness_root")?,
            annex_root: decode_optional_hash32(proto.annex_root, "block annex_root")?,
            seat_participation: decode_seat_participation(
                proto.seat_participation,
                "block seat_participation",
            )?,
            frame_hash: decode_optional_hash32(proto.frame_hash, "block frame_hash")?,
            claim_frame: crate::aggregation::chain::decode_wire_frame(&proto.claim_frame)?,
            ldf_certificate_digest: decode_optional_hash32(
                proto.ldf_certificate_digest,
                "block ldf_certificate_digest",
            )?,
            lanes: decode_lane_roots(&proto.lanes)?,
            lane_section: if proto.lane_section.is_empty() {
                None
            } else {
                Some(
                    crate::bud::lane::LaneSection::from_wire(&proto.lane_section)
                        .map_err(|e| format!("Invalid block lane_section: {e}"))?,
                )
            },
            ldf_certificate,
        })
    }
}

impl From<&NetworkMessage> for pb::ProtoNetworkMessage {
    fn from(msg: &NetworkMessage) -> Self {
        let payload = match msg {
            NetworkMessage::Handshake {
                version_major,
                version_minor,
                chain_id,
                best_height,
                validator_set_hash,
                supported_schemes,
            } => pb::proto_network_message::Payload::Handshake(pb::ProtoHandshake {
                version_major: *version_major,
                version_minor: *version_minor,
                chain_id: *chain_id,
                best_height: *best_height,
                validator_set_hash: validator_set_hash.clone(),
                supported_schemes: supported_schemes.clone(),
            }),
            NetworkMessage::HandshakeAck {
                version_major,
                version_minor,
                chain_id,
                best_height,
                validator_set_hash,
                supported_schemes,
            } => pb::proto_network_message::Payload::HandshakeAck(pb::ProtoHandshakeAck {
                version_major: *version_major,
                version_minor: *version_minor,
                chain_id: *chain_id,
                best_height: *best_height,
                validator_set_hash: validator_set_hash.clone(),
                supported_schemes: supported_schemes.clone(),
            }),
            NetworkMessage::Block(block) => {
                pb::proto_network_message::Payload::Block(pb::ProtoBlock::from(&**block))
            }
            NetworkMessage::Transaction(tx) => {
                pb::proto_network_message::Payload::Transaction(pb::ProtoTransaction::from(tx))
            }
            NetworkMessage::GetHeaders { locator, limit } => {
                pb::proto_network_message::Payload::GetHeaders(pb::ProtoGetHeaders {
                    locator: locator.clone(),
                    limit: *limit,
                })
            }
            NetworkMessage::Headers(headers) => {
                pb::proto_network_message::Payload::Headers(pb::ProtoHeaders {
                    headers: headers.iter().map(pb::ProtoBlockHeader::from).collect(),
                })
            }
            NetworkMessage::GetBlocksRange { from, to } => {
                pb::proto_network_message::Payload::GetBlocksRange(pb::ProtoGetBlocksRange {
                    from_index: *from,
                    to_index: *to,
                })
            }
            NetworkMessage::Blocks(blocks) => {
                pb::proto_network_message::Payload::Blocks(pb::ProtoBlocks {
                    blocks: blocks.iter().map(pb::ProtoBlock::from).collect(),
                })
            }
            NetworkMessage::GetBlocksByHeight {
                from_height,
                to_height,
            } => {
                pb::proto_network_message::Payload::GetBlocksByHeight(pb::ProtoGetBlocksByHeight {
                    from_height: *from_height,
                    to_height: *to_height,
                })
            }
            NetworkMessage::BlocksByHeight(blocks) => {
                pb::proto_network_message::Payload::BlocksByHeight(pb::ProtoBlocksByHeight {
                    blocks: blocks.iter().map(pb::ProtoBlock::from).collect(),
                })
            }
            NetworkMessage::StateSnapshotResponse {
                height,
                state_root,
                ok,
            } => pb::proto_network_message::Payload::StateSnapshotResponse(
                pb::ProtoStateSnapshotResponse {
                    height: *height,
                    state_root: state_root.clone(),
                    ok: *ok,
                },
            ),
            NetworkMessage::NewTip { height, hash } => {
                pb::proto_network_message::Payload::NewTip(pb::ProtoNewTip {
                    height: *height,
                    hash: hash.clone(),
                })
            }
            NetworkMessage::GetStateSnapshot { height } => {
                pb::proto_network_message::Payload::GetStateSnapshot(pb::ProtoGetStateSnapshot {
                    height: *height,
                })
            }
            NetworkMessage::SnapshotChunk {
                height,
                index,
                total,
                data,
                session_id,
            } => pb::proto_network_message::Payload::SnapshotChunk(pb::ProtoSnapshotChunk {
                height: *height,
                index: *index,
                total: *total,
                data: data.clone(),
                session_id: *session_id,
            }),
            NetworkMessage::Prevote {
                epoch,
                checkpoint_height,
                checkpoint_hash,
                voter_id,
                sig_bls,
                auth_sig,
            } => pb::proto_network_message::Payload::Prevote(pb::ProtoPrevote {
                epoch: *epoch,
                checkpoint_height: *checkpoint_height,
                checkpoint_hash: checkpoint_hash.clone(),
                voter_id: voter_id.clone(),
                sig_bls: sig_bls.clone(),
                auth_sig: auth_sig.clone(),
            }),
            NetworkMessage::Precommit {
                epoch,
                checkpoint_height,
                checkpoint_hash,
                voter_id,
                sig_bls,
                auth_sig,
                lane_sig,
            } => pb::proto_network_message::Payload::Precommit(pb::ProtoPrecommit {
                epoch: *epoch,
                checkpoint_height: *checkpoint_height,
                checkpoint_hash: checkpoint_hash.clone(),
                voter_id: voter_id.clone(),
                sig_bls: sig_bls.clone(),
                auth_sig: auth_sig.clone(),
                lane_sig: lane_sig.clone(),
            }),
            NetworkMessage::FinalityCert {
                epoch,
                checkpoint_height,
                checkpoint_hash,
                agg_sig_bls,
                bitmap,
                set_hash,
                scheme_id,
                seat_table_version,
            } => pb::proto_network_message::Payload::FinalityCert(pb::ProtoFinalityCert {
                epoch: *epoch,
                checkpoint_height: *checkpoint_height,
                checkpoint_hash: checkpoint_hash.clone(),
                agg_sig_bls: agg_sig_bls.clone(),
                bitmap: bitmap.clone(),
                set_hash: set_hash.clone(),
                scheme_id: scheme_id.clone(),
                seat_table_version: *seat_table_version,
            }),
            NetworkMessage::GetFinalityCert { checkpoint_height } => {
                pb::proto_network_message::Payload::GetFinalityCert(pb::ProtoGetFinalityCert {
                    checkpoint_height: *checkpoint_height,
                })
            }
            NetworkMessage::FinalityCertResponse {
                found,
                epoch,
                checkpoint_height,
                checkpoint_hash,
                agg_sig_bls,
                bitmap,
                set_hash,
                scheme_id,
                seat_table_version,
            } => pb::proto_network_message::Payload::FinalityCertResponse(
                pb::ProtoFinalityCertResponse {
                    found: *found,
                    cert: if *found {
                        Some(pb::ProtoFinalityCert {
                            epoch: *epoch,
                            checkpoint_height: *checkpoint_height,
                            checkpoint_hash: checkpoint_hash.clone(),
                            agg_sig_bls: agg_sig_bls.clone(),
                            bitmap: bitmap.clone(),
                            set_hash: set_hash.clone(),
                            scheme_id: scheme_id.clone(),
                            seat_table_version: *seat_table_version,
                        })
                    } else {
                        None
                    },
                },
            ),
            NetworkMessage::GetLdfCertificate {
                epoch,
                checkpoint_height,
                chunk_index,
            } => {
                pb::proto_network_message::Payload::GetLdfCertificate(pb::ProtoGetLdfCertificate {
                    epoch: *epoch,
                    checkpoint_height: *checkpoint_height,
                    chunk_index: *chunk_index,
                })
            }
            NetworkMessage::LdfCertificateResponse {
                epoch,
                checkpoint_height,
                checkpoint_hash,
                certificate_data,
                found,
                chunk_index,
                chunk_count,
            } => pb::proto_network_message::Payload::LdfCertificateResponse(
                pb::ProtoLdfCertificateResponse {
                    epoch: *epoch,
                    checkpoint_height: *checkpoint_height,
                    checkpoint_hash: checkpoint_hash.clone(),
                    certificate_data: certificate_data.clone(),
                    found: *found,
                    chunk_index: *chunk_index,
                    chunk_count: *chunk_count,
                },
            ),
            NetworkMessage::LdfAttestation(att) => {
                pb::proto_network_message::Payload::LdfAttestation(pb::ProtoLdfAttestation {
                    lane: u32::from(att.lane.tag()),
                    checkpoint_height: att.checkpoint_height,
                    subject_digest: att.subject_digest.to_vec(),
                    member: att.member.to_vec(),
                    signature: att.signature.clone(),
                })
            }
            NetworkMessage::BlockLock(lock) => {
                pb::proto_network_message::Payload::BlockLock(pb::ProtoBlockLock {
                    data: bincode::serialize(lock).unwrap_or_default(),
                })
            }
            NetworkMessage::DomainCommitment(commitment) => {
                pb::proto_network_message::Payload::DomainCommitment(pb::ProtoDomainCommitment {
                    data: serialize_payload_or_log("DomainCommitment", commitment),
                })
            }
            NetworkMessage::VerifiedDomainCommitment(payload) => {
                pb::proto_network_message::Payload::VerifiedDomainCommitment(
                    pb::ProtoVerifiedDomainCommitment {
                        data: serialize_payload_or_log("VerifiedDomainCommitment", payload),
                    },
                )
            }
            NetworkMessage::SlashingEvidence(evidence) => {
                pb::proto_network_message::Payload::SlashingEvidence(
                    pb::ProtoSlashingEvidence::from(evidence.as_ref()),
                )
            }
            NetworkMessage::Lanes(messages) => {
                pb::proto_network_message::Payload::Lanes(pb::ProtoLanes {
                    messages: crate::bud::lane::write_list(messages),
                })
            }
            NetworkMessage::AggObject {
                envelope,
                transaction,
            } => pb::proto_network_message::Payload::AggObject(pb::ProtoAggObject {
                envelope: envelope.clone(),
                transaction: Some(pb::ProtoTransaction::from(transaction)),
            }),
            NetworkMessage::AggFrame(frame) => {
                pb::proto_network_message::Payload::AggFrame(pb::ProtoAggFrame {
                    frame: frame.clone(),
                })
            }
            NetworkMessage::GlobalHeader(header) => {
                pb::proto_network_message::Payload::GlobalHeader(pb::ProtoGlobalHeader {
                    data: serialize_payload_or_log("GlobalHeader", header),
                })
            }
            NetworkMessage::CrossDomainMessage(msg) => {
                pb::proto_network_message::Payload::CrossDomainMessage(
                    pb::ProtoCrossDomainMessage {
                        data: serialize_payload_or_log("CrossDomainMessage", msg),
                    },
                )
            }
        };

        Self {
            payload: Some(payload),
        }
    }
}

impl TryFrom<pb::ProtoNetworkMessage> for NetworkMessage {
    type Error = String;
    fn try_from(proto: pb::ProtoNetworkMessage) -> Result<Self, Self::Error> {
        let payload = proto
            .payload
            .ok_or("Empty payload in ProtoNetworkMessage")?;
        match payload {
            pb::proto_network_message::Payload::Handshake(h) => {
                if h.supported_schemes.len() > 64 {
                    return Err("Handshake supported_schemes exceeds limit".into());
                }
                Ok(Self::Handshake {
                    version_major: h.version_major,
                    version_minor: h.version_minor,
                    chain_id: h.chain_id,
                    best_height: h.best_height,
                    validator_set_hash: h.validator_set_hash,
                    supported_schemes: h.supported_schemes,
                })
            }
            pb::proto_network_message::Payload::HandshakeAck(h) => {
                if h.supported_schemes.len() > 64 {
                    return Err("HandshakeAck supported_schemes exceeds limit".into());
                }
                Ok(Self::HandshakeAck {
                    version_major: h.version_major,
                    version_minor: h.version_minor,
                    chain_id: h.chain_id,
                    best_height: h.best_height,
                    validator_set_hash: h.validator_set_hash,
                    supported_schemes: h.supported_schemes,
                })
            }
            pb::proto_network_message::Payload::Block(b) => {
                Ok(Self::Block(Box::new(Block::try_from(b)?)))
            }
            pb::proto_network_message::Payload::Transaction(t) => {
                Ok(Self::Transaction(Transaction::try_from(t)?))
            }
            pb::proto_network_message::Payload::GetHeaders(h) => {
                if h.locator.len() > crate::network::protocol::MAX_HEADER_LOCATOR_HASHES {
                    return Err("GetHeaders locator exceeds the limit".into());
                }
                Ok(Self::GetHeaders {
                    locator: h.locator,
                    limit: h.limit,
                })
            }
            pb::proto_network_message::Payload::Headers(h) => {
                // Refuse before the second allocation pass: the count limit
                // used to be applied only after every header was converted.
                if h.headers.len() > crate::network::protocol::MAX_HEADERS_PER_REQUEST as usize {
                    return Err("Headers message exceeds the header limit".into());
                }
                let mut headers = Vec::with_capacity(h.headers.len());
                for header in h.headers {
                    headers.push(BlockHeader::try_from(header)?);
                }
                Ok(Self::Headers(headers))
            }
            pb::proto_network_message::Payload::GetBlocksRange(r) => Ok(Self::GetBlocksRange {
                from: r.from_index,
                to: r.to_index,
            }),
            pb::proto_network_message::Payload::Blocks(b) => {
                if b.blocks.len() > crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS {
                    return Err("Blocks message exceeds the block limit".into());
                }
                let mut blocks = Vec::with_capacity(b.blocks.len());
                for block in b.blocks {
                    blocks.push(Block::try_from(block)?);
                }
                Ok(Self::Blocks(blocks))
            }
            pb::proto_network_message::Payload::GetBlocksByHeight(r) => {
                Ok(Self::GetBlocksByHeight {
                    from_height: r.from_height,
                    to_height: r.to_height,
                })
            }
            pb::proto_network_message::Payload::BlocksByHeight(b) => {
                if b.blocks.len() > crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS {
                    return Err("BlocksByHeight message exceeds the block limit".into());
                }
                let mut blocks = Vec::with_capacity(b.blocks.len());
                for block in b.blocks {
                    blocks.push(Block::try_from(block)?);
                }
                Ok(Self::BlocksByHeight(blocks))
            }
            pb::proto_network_message::Payload::StateSnapshotResponse(r) => {
                Ok(Self::StateSnapshotResponse {
                    height: r.height,
                    state_root: r.state_root,
                    ok: r.ok,
                })
            }
            pb::proto_network_message::Payload::NewTip(t) => Ok(Self::NewTip {
                height: t.height,
                hash: t.hash,
            }),
            pb::proto_network_message::Payload::GetStateSnapshot(s) => {
                Ok(Self::GetStateSnapshot { height: s.height })
            }
            pb::proto_network_message::Payload::SnapshotChunk(c) => Ok(Self::SnapshotChunk {
                height: c.height,
                index: c.index,
                total: c.total,
                data: c.data,
                session_id: c.session_id,
            }),
            pb::proto_network_message::Payload::Prevote(v) => Ok(Self::Prevote {
                epoch: v.epoch,
                checkpoint_height: v.checkpoint_height,
                checkpoint_hash: v.checkpoint_hash,
                voter_id: v.voter_id,
                sig_bls: v.sig_bls,
                auth_sig: v.auth_sig,
            }),
            pb::proto_network_message::Payload::Precommit(v) => Ok(Self::Precommit {
                epoch: v.epoch,
                checkpoint_height: v.checkpoint_height,
                checkpoint_hash: v.checkpoint_hash,
                voter_id: v.voter_id,
                sig_bls: v.sig_bls,
                auth_sig: v.auth_sig,
                lane_sig: v.lane_sig,
            }),
            pb::proto_network_message::Payload::FinalityCert(f) => Ok(Self::FinalityCert {
                epoch: f.epoch,
                checkpoint_height: f.checkpoint_height,
                checkpoint_hash: f.checkpoint_hash,
                agg_sig_bls: f.agg_sig_bls,
                bitmap: f.bitmap,
                set_hash: f.set_hash,
                scheme_id: f.scheme_id,
                seat_table_version: f.seat_table_version,
            }),
            pb::proto_network_message::Payload::GetFinalityCert(q) => Ok(Self::GetFinalityCert {
                checkpoint_height: q.checkpoint_height,
            }),
            pb::proto_network_message::Payload::FinalityCertResponse(r) => {
                if !r.found {
                    if r.cert.is_some() {
                        return Err(
                            "FinalityCertResponse with found=false must not carry cert".into()
                        );
                    }
                    return Ok(Self::FinalityCertResponse {
                        found: false,
                        epoch: 0,
                        checkpoint_height: 0,
                        checkpoint_hash: String::new(),
                        agg_sig_bls: Vec::new(),
                        bitmap: Vec::new(),
                        set_hash: String::new(),
                        scheme_id: String::new(),
                        seat_table_version: 0,
                    });
                }
                let f = r
                    .cert
                    .ok_or("FinalityCertResponse with found=true is missing cert")?;
                Ok(Self::FinalityCertResponse {
                    found: true,
                    epoch: f.epoch,
                    checkpoint_height: f.checkpoint_height,
                    checkpoint_hash: f.checkpoint_hash,
                    agg_sig_bls: f.agg_sig_bls,
                    bitmap: f.bitmap,
                    set_hash: f.set_hash,
                    scheme_id: f.scheme_id,
                    seat_table_version: f.seat_table_version,
                })
            }
            pb::proto_network_message::Payload::GetLdfCertificate(q) => {
                Ok(Self::GetLdfCertificate {
                    epoch: q.epoch,
                    checkpoint_height: q.checkpoint_height,
                    chunk_index: q.chunk_index,
                })
            }
            pb::proto_network_message::Payload::LdfCertificateResponse(q) => {
                if q.certificate_data.len() > crate::consensus::ldf::wire::LDF_CHUNK_BYTES {
                    return Err("LDF certificate chunk exceeds the chunk size".into());
                }
                Ok(Self::LdfCertificateResponse {
                    epoch: q.epoch,
                    checkpoint_height: q.checkpoint_height,
                    checkpoint_hash: q.checkpoint_hash,
                    certificate_data: q.certificate_data,
                    found: q.found,
                    chunk_index: q.chunk_index,
                    chunk_count: q.chunk_count,
                })
            }
            pb::proto_network_message::Payload::LdfAttestation(a) => {
                use crate::consensus::ldf::sig::Lane;
                let lane = if a.lane == u32::from(Lane::A.tag()) {
                    Lane::A
                } else if a.lane == u32::from(Lane::B.tag()) {
                    Lane::B
                } else {
                    return Err(format!("unknown lane tag {}", a.lane));
                };
                if a.signature.len() > crate::consensus::ldf::wire::MAX_LANE_SIGNATURE_BYTES {
                    return Err("lane signature exceeds the largest lane signature".into());
                }
                let subject_digest: [u8; 32] = a
                    .subject_digest
                    .try_into()
                    .map_err(|_| "subject digest must be 32 bytes".to_string())?;
                let member: [u8; 32] = a
                    .member
                    .try_into()
                    .map_err(|_| "lane member id must be 32 bytes".to_string())?;
                Ok(Self::LdfAttestation(
                    crate::consensus::ldf::aggregate::LdfAttestation {
                        lane,
                        checkpoint_height: a.checkpoint_height,
                        subject_digest,
                        member,
                        signature: a.signature,
                    },
                ))
            }
            pb::proto_network_message::Payload::BlockLock(l) => {
                let lock = decode_bounded_bincode::<crate::consensus::ldf::lock::BlockLock>(
                    &l.data,
                    MAX_BLOCK_LOCK_BYTES,
                )
                .map_err(|e| format!("Invalid block lock: {e}"))?;
                Ok(Self::BlockLock(lock))
            }
            pb::proto_network_message::Payload::DomainCommitment(c) => {
                let commitment = decode_bounded_json(&c.data, "domain commitment payload")?;
                Ok(Self::DomainCommitment(commitment))
            }
            pb::proto_network_message::Payload::VerifiedDomainCommitment(c) => {
                let payload = decode_bounded_json(&c.data, "verified domain commitment payload")?;
                Ok(Self::VerifiedDomainCommitment(payload))
            }
            pb::proto_network_message::Payload::SlashingEvidence(e) => Ok(Self::SlashingEvidence(
                Box::new(SlashingEvidence::try_from(e)?),
            )),
            pb::proto_network_message::Payload::Lanes(lanes) => {
                crate::bud::lane::whole_list(&lanes.messages)
                    .map(Self::Lanes)
                    .map_err(|e| format!("Invalid lanes: {e}"))
            }
            pb::proto_network_message::Payload::AggObject(object) => {
                if object.envelope.is_empty()
                    || object.envelope.len() > crate::network::protocol::MAX_AGG_OBJECT_BYTES
                {
                    return Err("AggObject envelope is empty or over the limit".into());
                }
                let transaction = object
                    .transaction
                    .ok_or_else(|| "AggObject carries no transaction".to_string())?;
                Ok(Self::AggObject {
                    envelope: object.envelope,
                    transaction: Transaction::try_from(transaction)?,
                })
            }
            pb::proto_network_message::Payload::AggFrame(frame) => {
                if frame.frame.is_empty() {
                    return Err("AggFrame is empty".into());
                }
                Ok(Self::AggFrame(frame.frame))
            }
            pb::proto_network_message::Payload::GlobalHeader(h) => {
                let header = decode_bounded_json(&h.data, "global header payload")?;
                Ok(Self::GlobalHeader(header))
            }
            pb::proto_network_message::Payload::CrossDomainMessage(m) => {
                let msg = decode_bounded_json(&m.data, "cross domain message payload")?;
                Ok(Self::CrossDomainMessage(msg))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::primitives::KeyPair;

    #[test]
    fn test_transaction_proto_conversion() {
        let keypair = KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new_with_fee(from, Address::zero(), 100, 1, 42, vec![1, 2, 3, 4]);
        tx.sign(&keypair);

        let proto_tx = pb::ProtoTransaction::from(&tx);

        let decoded_tx =
            Transaction::try_from(proto_tx).expect("Failed to decode proto transaction");

        assert_eq!(tx, decoded_tx);
    }

    /// A declared length is not a promise.
    ///
    /// Bincode exposes a sender-controlled collection count to Serde before
    /// the visitor consumes the elements. The shared decoder checks that count
    /// against an aggregate payload-derived budget before the visitor can
    /// reserve it, while the honest payload beside it still decodes.
    ///
    /// Canary: removing the aggregate count guard reopens the allocation
    /// amplification this regression refuses.
    #[test]
    fn p2p_bincode_is_bounded() {
        // `Vec<u8>` is a `u64` element count followed by that many bytes.
        let bomb = u64::MAX.to_le_bytes();
        let err = decode_tx_payload::<Vec<u8>>(&bomb, "probe")
            .expect_err("a u64::MAX element count must be refused");
        assert!(err.contains("Invalid probe payload"), "{err}");

        let honest = bincode::serialize(&"budlum".to_string()).expect("a string serializes");
        let back: String = decode_tx_payload(&honest, "probe").expect("an honest payload decodes");
        assert_eq!(back, "budlum");

        // The ceiling is checked before the decoder is entered, so the error
        // names the size rather than whatever the decoder made of the prefix.
        let over = MAX_TRANSACTION_TYPE_PAYLOAD_BYTES + 1;
        let oversized = vec![0u8; over];
        let err = decode_tx_payload::<Vec<u8>>(&oversized, "probe")
            .expect_err("a payload over the ceiling must be refused");
        assert!(err.contains("limit"), "{err}");

        // Just under the ceiling is still the decoder's problem, not the
        // length check's: the budget is a limit, not a lower bound on size.
        assert!(decode_tx_payload::<u64>(&0u64.to_le_bytes(), "probe").is_ok());
    }

    #[test]
    fn peer_transaction_rejects_a_collection_count_larger_than_its_payload() {
        use prost::Message as _;

        let keypair = KeyPair::generate().expect("generate keypair");
        let from = Address::from(keypair.public_key_bytes());
        let record = crate::registry::IdentityRecord::new(
            from,
            vec![crate::registry::VerificationMethod::new(
                [1u8; 32],
                crate::registry::MethodKind::AccountPolicy,
            )],
            vec![],
            0,
        )
        .expect("valid one-method record");
        let identity_tx = crate::registry::IdentityTx::Register { record };
        let mut tx = Transaction::new_with_fee(from, Address::zero(), 0, 1, 0, vec![]);
        tx.tx_type = TransactionType::Identity(identity_tx.clone());
        tx.sign(&keypair);

        let mut proto_tx = pb::ProtoTransaction::from(&tx);
        let Some(pb::proto_transaction::TypePayload::Identity(payload)) =
            proto_tx.type_payload.as_mut()
        else {
            panic!("identity transaction must encode as an identity payload");
        };
        let mut hostile = bincode::serialize(&identity_tx).expect("serialize identity payload");
        let subject_bytes = bincode::serialize(&from).expect("serialize address");
        let methods_count_offset = std::mem::size_of::<u32>() + subject_bytes.len();
        let methods_count_end = methods_count_offset + std::mem::size_of::<u64>();
        let encoded_one = 1u64.to_le_bytes();
        assert_eq!(
            hostile.get(methods_count_offset..methods_count_end),
            Some(&encoded_one[..]),
            "the identity method count follows the enum tag and encoded subject"
        );
        hostile[methods_count_offset..methods_count_end].copy_from_slice(&4_096u64.to_le_bytes());
        payload.data = hostile;

        let envelope = pb::ProtoNetworkMessage {
            payload: Some(pb::proto_network_message::Payload::Transaction(proto_tx)),
        };
        let bytes = envelope.encode_to_vec();
        assert!(bytes.len() <= crate::network::protocol::MAX_MESSAGE_SIZE);

        let error = NetworkMessage::from_bytes_validated(&bytes)
            .expect_err("a peer-controlled collection count must be refused before allocation");
        assert!(matches!(
            error,
            crate::network::protocol::MessageError::ParseError(message)
                if message.contains("IdentityTx payload")
                    && message.contains("sequence item count")
        ));
    }

    #[test]
    fn validated_network_transaction_refuses_hostile_bincode_sequence_length() {
        use prost::Message as _;

        let keypair = KeyPair::generate().expect("generate keypair");
        let from = Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new_with_fee(from, Address::zero(), 0, 1, 0, vec![]);
        tx.tx_type = TransactionType::Identity(crate::registry::IdentityTx::Register {
            record: crate::registry::IdentityRecord::new(
                from,
                vec![crate::registry::VerificationMethod::new(
                    [1u8; 32],
                    crate::registry::MethodKind::AccountPolicy,
                )],
                vec![],
                0,
            )
            .expect("valid one-method record"),
        });
        tx.sign(&keypair);

        let mut proto_tx = pb::ProtoTransaction::from(&tx);
        let Some(pb::proto_transaction::TypePayload::Identity(payload)) =
            proto_tx.type_payload.as_mut()
        else {
            panic!("identity transaction must encode as an identity payload");
        };
        payload.data = u64::MAX.to_le_bytes().to_vec();

        let envelope = pb::ProtoNetworkMessage {
            payload: Some(pb::proto_network_message::Payload::Transaction(proto_tx)),
        };
        let bytes = envelope.encode_to_vec();
        assert!(bytes.len() <= crate::network::protocol::MAX_MESSAGE_SIZE);

        let error = NetworkMessage::from_bytes_validated(&bytes)
            .expect_err("a peer-controlled bincode length must be refused");
        assert!(matches!(
            error,
            crate::network::protocol::MessageError::ParseError(message)
                if message.contains("IdentityTx payload")
        ));
    }

    #[test]
    fn oversized_item_counts_are_refused_before_conversion() {
        let headers = pb::ProtoNetworkMessage {
            payload: Some(pb::proto_network_message::Payload::Headers(
                pb::ProtoHeaders {
                    headers: vec![
                        pb::ProtoBlockHeader::default();
                        crate::network::protocol::MAX_HEADERS_PER_REQUEST as usize + 1
                    ],
                },
            )),
        };
        let err = NetworkMessage::try_from(headers).expect_err("too many headers");
        assert!(err.contains("header limit"), "{err}");
        let blocks = pb::ProtoNetworkMessage {
            payload: Some(pb::proto_network_message::Payload::Blocks(
                pb::ProtoBlocks {
                    blocks: vec![
                        pb::ProtoBlock::default();
                        crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS + 1
                    ],
                },
            )),
        };
        let err = NetworkMessage::try_from(blocks).expect_err("too many blocks");
        assert!(err.contains("block limit"), "{err}");
    }

    #[test]
    fn ai_model_register_keeps_execution_fields_over_the_wire() {
        let keypair = KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());
        let spec = crate::ai::types::AiModelSpec {
            model_id: crate::ai::types::AiModelId([1u8; 32]),
            model_hash: [2u8; 32],
            owner: from,
            min_verifier_count: 3,
            agreement_threshold: 2,
            max_input_ref_bytes: 1024,
            max_output_ref_bytes: 2048,
            request_deadline_blocks: 100,
            result_deadline_blocks: 50,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some([9u8; 32]),
            execution_class: 1,
            execution_dims: Some(vec![4, 8, 2]),
            execution_weights_digest: Some([7u8; 32]),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let mut tx = Transaction::new_with_fee(from, Address::zero(), 0, 1, 1, vec![]);
        tx.tx_type = TransactionType::AiModelRegister(spec);
        let decoded = Transaction::try_from(pb::ProtoTransaction::from(&tx)).expect("decode");
        assert_eq!(tx.tx_type, decoded.tx_type);
    }

    #[test]
    fn v6_authorization_proto_roundtrip_preserves_scheme_id() {
        use crate::core::transaction::{
            multisig_address, MultisigAuthorizationV6, ML_DSA_87_SCHEME_ID, SIGNATURE_VERSION_V6,
        };

        // Standalone ML-DSA-87 multisig is retired: a V6 transaction still
        // decodes byte for byte, so a peer can be blamed for it, and
        // admission refuses it.
        let owners = [
            [0x11u8; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN],
            [0x22u8; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN],
        ];
        let mut tx = Transaction::new_with_fee(
            multisig_address(&owners, 2),
            Address::zero(),
            7,
            1,
            0,
            vec![],
        );
        tx.signature_version = SIGNATURE_VERSION_V6;
        tx.authorization = Some(MultisigAuthorizationV6 {
            scheme_id: ML_DSA_87_SCHEME_ID.to_string(),
            owners: owners.iter().map(|o| o.to_vec()).collect(),
            threshold: 2,
            signatures: owners
                .iter()
                .map(|o| {
                    (
                        o.to_vec(),
                        vec![0x33u8; crate::crypto::primitives::ML_DSA_87_SIGNATURE_LEN],
                    )
                })
                .collect(),
        });
        tx.hash = tx.calculate_hash();
        assert_eq!(
            tx.authorization.as_ref().map(|a| a.scheme_id.as_str()),
            Some(ML_DSA_87_SCHEME_ID)
        );

        let decoded = Transaction::try_from(pb::ProtoTransaction::from(&tx)).unwrap();
        assert_eq!(decoded, tx);
        assert!(!decoded.verify(), "a V6 transaction is never admitted");

        // A pre-profile peer that omits the field must not be upgraded by
        // inference: decoding may preserve the bytes for diagnostics, but
        // admission has to refuse the authorization.
        let mut legacy_wire = pb::ProtoTransaction::from(&tx);
        legacy_wire
            .authorization
            .as_mut()
            .expect("V6 authorization on wire")
            .scheme_id
            .clear();
        let legacy = Transaction::try_from(legacy_wire).unwrap();
        assert!(!legacy.verify());

        // Wire decode must reject oversized owners and signatures before
        // allocating a domain transaction.
        let max_owners = crate::core::transaction::MAX_V6_THRESHOLD_OWNERS;
        let mut oversized_sigs = pb::ProtoTransaction::from(&tx);
        oversized_sigs
            .authorization
            .as_mut()
            .expect("V6 authorization on wire")
            .signatures = vec![
            pb::ProtoOwnerSignature {
                public_key: vec![0u8; 32],
                signature: vec![0u8; 64],
            };
            max_owners + 1
        ];
        assert!(Transaction::try_from(oversized_sigs).is_err());

        let mut oversized_owners = pb::ProtoTransaction::from(&tx);
        oversized_owners
            .authorization
            .as_mut()
            .expect("V6 authorization on wire")
            .owners = vec![vec![0u8; 32]; max_owners + 1];
        assert!(Transaction::try_from(oversized_owners).is_err());
    }

    #[test]
    fn transaction_types_lossless_roundtrip() {
        let kp = KeyPair::generate().unwrap();
        let from = Address::from(kp.public_key_bytes());
        let to =
            Address::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
                .unwrap();

        let test_cases = vec![
            TransactionType::Transfer,
            TransactionType::Stake,
            TransactionType::RegisterConsensusKeys(
                crate::core::transaction::ConsensusKeyRegistration {
                    scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
                    bls_public_key: vec![2; 96],
                    pop_signature: vec![3; 48],
                    lane_key: vec![4; 64],
                    hcle_commitment: [5; 32],
                    hcle_length: 4096,
                },
            ),
            TransactionType::AiOperatorBond,
            TransactionType::AiOperatorUnbond,
            TransactionType::AiOperatorWithdraw,
            TransactionType::Unstake,
            TransactionType::Vote,
            TransactionType::ContractCall,
            TransactionType::BnsCreateOffer,
            TransactionType::BnsCancelOffer,
            TransactionType::BnsBuyName,
            TransactionType::BnsSetAddress,
            TransactionType::BnsSetPrimary,
            TransactionType::BnsSetRecords,
            TransactionType::BnsSetContent,
            TransactionType::BnsRegisterSubdomain,
            TransactionType::BnsRemoveSubdomain,
            TransactionType::BnsSetSubdomainContent,
            TransactionType::BnsSetStorage,
            TransactionType::BnsRenew,
            TransactionType::BnsTransfer,
            TransactionType::NftMint,
            TransactionType::NftTransfer,
            TransactionType::NftBurn,
            TransactionType::NftBoost {
                nft_id: 42,
                amount: 1000,
            },
            TransactionType::NftUpdateLight {
                nft_id: 42,
                delta_mcd: -15,
            },
            TransactionType::NftTag {
                nft_id: 42,
                tag: "legendary".into(),
            },
            TransactionType::UniversalRelay(crate::core::transaction::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0xabc".into(),
                payload: vec![1, 2, 3],
                external_nonce: 99,
            }),
            TransactionType::RelayerResult(crate::core::transaction::RelayerExternalResult {
                chain: crate::core::transaction::ExternalChain::Solana,
                tx_hash: "hash123".into(),
                success: true,
                message: None,
                receipt_proof: vec![9, 9, 9],
                external_state_root: [5u8; 32],
            }),
            TransactionType::AiOfferData {
                cid: crate::bud::ContentId::from_public_digest([7u8; 32], 0),
                price: 500,
            },
            TransactionType::AiPurchaseData { offer_id: 888 },
            TransactionType::BudlumxyzRegisterApp {
                name: "BudApp".into(),
                category: crate::budlumxyz::types::AppCategory::DeFi,
                website_url: "https://budlum.ai".into(),
                manifest_id: Some(crate::bud::ContentId::from_public_digest([8u8; 32], 0)),
            },
            TransactionType::BudlumxyzAttestApp { app_id: 4242 },
            TransactionType::AiModelRegister(crate::ai::types::AiModelSpec {
                model_id: crate::ai::types::AiModelId([1u8; 32]),
                model_hash: [2u8; 32],
                owner: from,
                min_verifier_count: 3,
                agreement_threshold: 2,
                max_input_ref_bytes: 1024,
                max_output_ref_bytes: 2048,
                request_deadline_blocks: 100,
                result_deadline_blocks: 50,
                version: 1,
                active: true,
                require_execution_proof: false,
                execution_program_hash: None,
                execution_class: 0,
                execution_dims: None,
                execution_weights_digest: None,
                modalities: crate::ai_inference::perception::ModalitySet::text_only(),
            }),
            TransactionType::AiInferenceRequest(crate::ai::types::AiInferenceRequest {
                request_id: crate::ai::types::AiRequestId([3u8; 32]),
                requester: from,
                model_id: crate::ai::types::AiModelId([1u8; 32]),
                input_commitment: [4u8; 32],
                input_ref: crate::ai::types::BoundedBytes::try_new(vec![10, 20, 30]).unwrap(),
                max_fee: 50,
                callback: Some(to),
                submitted_at_block: 10,
                deadline_block: 110,
                effort: crate::ai_inference::effort::EffortTier::default(),
                perception: None,
            }),
            TransactionType::AiInferenceResult(crate::ai::types::AiInferenceResult {
                request_id: crate::ai::types::AiRequestId([3u8; 32]),
                verifier: from,
                output_commitment: [5u8; 32],
                output_ref: crate::ai::types::BoundedBytes::try_new(vec![40, 50, 60]).unwrap(),
                result_nonce: 1,
                signature: vec![7, 7, 7],
                submitted_at_block: 15,
            }),
            TransactionType::StateUpdate {
                domain_id: 7,
                domain_height: 42,
                state_updates: vec![(to, 5), (from, 6)],
            },
            TransactionType::Vault(crate::socialfi::VaultTx::MoveMember {
                from: 3,
                to: 4,
                member: 5,
            }),
            TransactionType::Identity(crate::registry::IdentityTx::Register {
                record: crate::registry::IdentityRecord::new(
                    from,
                    vec![crate::registry::VerificationMethod::new(
                        [1u8; 32],
                        crate::registry::MethodKind::AccountPolicy,
                    )],
                    vec![],
                    0,
                )
                .expect("a one-method record with no guardians is well-formed"),
            }),
            TransactionType::ExternalDomain(
                crate::cross_domain::external::ExternalDomainTx::ScheduleFork {
                    domain: crate::cross_domain::external::DomainKey([8u8; 32]),
                    old_version: 2,
                    new_version: 3,
                    fork_height: 500,
                    grace_heights: 10,
                },
            ),
            TransactionType::ExternalDomain(
                crate::cross_domain::external::ExternalDomainTx::SetQuorumPolicy {
                    domain: crate::cross_domain::external::DomainKey([8u8; 32]),
                    policy: crate::cross_domain::external::QuorumPolicy::strict(2, 3),
                },
            ),
            TransactionType::ExternalDomain(
                crate::cross_domain::external::ExternalDomainTx::SubmitEvidence(Box::new(
                    crate::cross_domain::external::RawConsensusEvidence {
                        adapter: crate::cross_domain::external::AdapterId::from_name("eth"),
                        evidence_version: 2,
                        network: "sepolia".to_string(),
                        payload: vec![7u8; 64],
                        declared_height: 64,
                        declared_root: [9u8; 32],
                        submitter: from,
                    },
                )),
            ),
            TransactionType::Settlement(crate::settlement::domains::SettlementTx::SetZkProgram {
                domain_id: 7,
                program: [5u8; 32],
                allow: true,
            }),
            TransactionType::Settlement(crate::settlement::domains::SettlementTx::RegisterDomain(
                Box::new(crate::domain::ConsensusDomain {
                    id: 9,
                    kind: crate::domain::ConsensusKind::Bft,
                    status: crate::domain::DomainStatus::Active,
                    domain_chain_id: 45_263,
                    operator: Some(from),
                    operator_bond: 1_000,
                    config_hash: [1u8; 32],
                    validator_set_hash: [2u8; 32],
                    finality_adapter: "bft-quorum-commit".to_string(),
                    min_confirmations: 1,
                    bridge_enabled: false,
                    block_hash_scheme: crate::domain::RootScheme::Sha3_256,
                    state_root_scheme: crate::domain::RootScheme::Sha3_256,
                    tx_root_scheme: crate::domain::RootScheme::Sha3_256,
                    last_committed_height: 0,
                    last_committed_hash: [0u8; 32],
                    pow_parameters: None,
                    zk_program_allowlist: vec![[3u8; 32]],
                    plugin_code_hash: None,
                    genesis_state_root: [0u8; 32],
                }),
            )),
            TransactionType::Bridge(crate::cross_domain::bridge_tx::BridgeTx::RegisterAsset {
                asset_id: crate::cross_domain::AssetId([4u8; 32]),
                domain: 3,
            }),
            TransactionType::Bridge(crate::cross_domain::bridge_tx::BridgeTx::Lock(
                crate::cross_domain::bridge_tx::LockRequest {
                    source_domain: 1,
                    target_domain: 2,
                    source_height: 10,
                    event_index: 0,
                    asset_id: crate::cross_domain::AssetId([4u8; 32]),
                    recipient: from,
                    amount: 500,
                    expiry_height: 900,
                },
            )),
            TransactionType::Bridge(crate::cross_domain::bridge_tx::BridgeTx::RelayProof {
                message_id: [6u8; 32],
                source_domain: 1,
                proof: crate::cross_domain::MerkleProof {
                    leaf: [7u8; 32],
                    index: 1,
                    siblings: vec![[8u8; 32]],
                },
            }),
        ];

        for tx_type in test_cases {
            let mut tx = Transaction::new_with_chain_id(
                from,
                to,
                100,
                10,
                1,
                vec![1],
                45262,
                tx_type.clone(),
            );
            tx.sign(&kp);

            let proto_tx = pb::ProtoTransaction::from(&tx);
            let decoded_tx = Transaction::try_from(proto_tx.clone())
                .unwrap_or_else(|e| panic!("Failed to decode {tx_type:?}: {e}"));

            assert_eq!(tx, decoded_tx, "Mismatch on roundtrip for {tx_type:?}");
            assert_eq!(tx.hash, decoded_tx.hash);
        }
    }

    #[test]
    fn test_p0_fail_closed_unknown_or_corrupt_payload() {
        let mut proto = pb::ProtoTransaction {
            from: "0000000000000000000000000000000000000000000000000000000000000001".into(),
            to: "0000000000000000000000000000000000000000000000000000000000000002".into(),
            amount: 10,
            fee: 1,
            max_fee: 1,
            priority_fee: 0,
            nonce: 0,
            data: vec![],
            timestamp: "1000".into(),
            hash: "abc".into(),
            signature: vec![],
            chain_id: 45262,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: pb::ProtoTransactionType::NftBoost as i32,
            wire_version: TX_WIRE_VERSION,
            type_payload: None, // Missing payload for NftBoost!
            signer_public_key: Vec::new(),
            authorization: None,
            auth_claim: Vec::new(),
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };

        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = pb::ProtoTransactionType::Identity as i32;
        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = pb::ProtoTransactionType::Vault as i32;
        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = pb::ProtoTransactionType::ExternalDomain as i32;
        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = pb::ProtoTransactionType::Settlement as i32;
        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = pb::ProtoTransactionType::Bridge as i32;
        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = 999; // Unknown transaction type tag
        assert!(Transaction::try_from(proto).is_err());
    }

    #[test]
    fn rejects_oversized_transaction_payload_before_deserialization() {
        let mut proto = pb::ProtoTransaction {
            from: "0000000000000000000000000000000000000000000000000000000000000001".into(),
            to: "0000000000000000000000000000000000000000000000000000000000000002".into(),
            amount: 0,
            fee: 0,
            max_fee: 0,
            priority_fee: 0,
            nonce: 0,
            data: vec![],
            timestamp: "1000".into(),
            hash: "abc".into(),
            signature: vec![],
            chain_id: 45262,
            signature_version: crate::core::transaction::SIGNATURE_VERSION_V5,
            tx_type: pb::ProtoTransactionType::Identity as i32,
            wire_version: TX_WIRE_VERSION,
            type_payload: Some(pb::proto_transaction::TypePayload::Identity(
                pb::ProtoIdentityTx {
                    data: vec![0u8; MAX_TRANSACTION_TYPE_PAYLOAD_BYTES + 1],
                },
            )),
            signer_public_key: Vec::new(),
            authorization: None,
            auth_claim: Vec::new(),
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        assert!(Transaction::try_from(proto.clone()).is_err());

        proto.tx_type = pb::ProtoTransactionType::Vault as i32;
        proto.type_payload = Some(pb::proto_transaction::TypePayload::Vault(
            pb::ProtoVaultTx {
                data: vec![0u8; MAX_TRANSACTION_TYPE_PAYLOAD_BYTES + 1],
            },
        ));
        assert!(Transaction::try_from(proto).is_err());
    }

    #[test]
    fn a_bincode_payload_failure_gives_an_empty_payload_after_logging() {
        struct Refuses;
        impl serde::Serialize for Refuses {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("refused"))
            }
        }
        assert!(bincode_payload_or_log("Refuses", &Refuses).is_empty());
        assert!(!bincode_payload_or_log("u8", &7u8).is_empty());
    }

    #[test]
    fn a_transaction_with_a_foreign_wire_version_is_refused() {
        let tx = Transaction::new(
            crate::core::address::Address::from([1u8; 32]),
            crate::core::address::Address::from([2u8; 32]),
            10,
            vec![],
        );
        let mut proto = pb::ProtoTransaction::from(&tx);
        assert!(Transaction::try_from(proto.clone()).is_ok());
        for version in [0u32, 1, 2, 4] {
            proto.wire_version = version;
            let error = Transaction::try_from(proto.clone()).expect_err("foreign version");
            assert!(error.contains("wire version"));
        }
    }

    /// A header that carries every optional field survives the wire and still
    /// hashes to the hash it arrived with.
    ///
    /// This is the sync path's load-bearing property: a follower asks for
    /// headers, and the first thing it does with the answer is
    /// `validate_header_batch`, which recomputes each hash from the fields on
    /// the wire. One field dropped by the encoder makes every header invalid,
    /// the follower rejects the batch, and it re-asks the same peer for the
    /// same headers forever - which looks like a slow follower, not a broken
    /// message. The round-trip equality test above covers `Block::new`, whose
    /// optional fields are all empty, so the encoders for those fields were
    /// never exercised.
    #[test]
    fn a_header_with_every_optional_field_keeps_its_hash_across_the_wire() {
        let keypair = KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());
        let mut block = Block::new(10, "aa".repeat(32), vec![]);
        block.state_root = "STATE_ROOT".to_string();
        block.tx_root = "TX_ROOT".to_string();
        block.proposal_commit = [0x61; 32];
        block.parent_lock_hash = [0x62; 32];
        block.ladder_index = 9;
        block.ladder_value = [0x63; 32];
        block.lane_flags = crate::consensus::ldf::lock::LaneFlags(
            crate::consensus::ldf::lock::LaneFlags::LOCKED
                | crate::consensus::ldf::lock::LaneFlags::CHECKPOINT,
        );
        block.hub_echo = Some([0x64; 32]);
        block.next_validator_set_hash = Some([0x65; 32]);
        block.next_lane_set_root = Some([0x66; 32]);
        block.shards_root = Some([0x22; 32]);
        block.witness_root = Some([0x33; 32]);
        block.annex_root = Some([0x34; 32]);
        block.domain_digest = vec![0x44; 32];
        block.domain_witness = vec![0x55; 96];
        block.validator_set_hash = "abc123".to_string();
        block.producer = Some(from);
        block.seal = vec![0x5e; 1_748];
        block.epoch = 7;
        block.slot = 21;
        block.nonce = 4_242;
        block.hash = block.calculate_hash();

        let header = BlockHeader::from_block(&block);
        let decoded = BlockHeader::try_from(pb::ProtoBlockHeader::from(&header))
            .expect("a valid header must decode");
        assert_eq!(decoded, header, "a field was lost on the wire");
        assert_eq!(
            decoded.calculate_hash(),
            decoded.hash,
            "the decoded header does not hash to the hash it carries, so \
             validate_header_batch refuses every batch built from it"
        );
        NetworkMessage::validate_header_batch(std::slice::from_ref(&decoded), decoded.chain_id)
            .expect("the header must pass the batch check a follower runs");
    }

    #[test]
    fn test_block_proto_conversion() {
        let keypair = KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new(from, Address::zero(), 50, vec![]);
        tx.sign(&keypair);

        let mut block = Block::new(10, "PREV_HASH".to_string(), vec![tx]);
        block.state_root = "STATE_ROOT".to_string();
        block.tx_root = "TX_ROOT".to_string();
        block.parent_lock = Some(crate::consensus::ldf::lock::BlockLock {
            chain_id: block.chain_id,
            height: 9,
            round: 0,
            proposal_commit: [0x5a; 32],
            parent_lock_hash: [0x5b; 32],
            ladder_index: 3,
            ladder_value: [0x5c; 32],
            rank: 0,
            leader: [0x5d; 32],
            hcle_reveal: [0x5e; 32],
            signature: vec![0x5f; 64],
            pruned: None,
        });
        block.producer = Some(from);
        block.sign(&keypair);

        let proto_block = pb::ProtoBlock::from(&block);
        let header = BlockHeader::from_block(&block);
        let proto_header = pb::ProtoBlockHeader::from(&header);

        let decoded_block = Block::try_from(proto_block).expect("Failed to decode proto block");
        let decoded_header =
            BlockHeader::try_from(proto_header).expect("Failed to decode proto block header");

        assert_eq!(block, decoded_block);
        assert_eq!(header, decoded_header);
    }

    #[test]
    fn test_network_message_block_conversion() {
        let block = Block::new(1, "PREV".to_string(), vec![]);
        let msg = NetworkMessage::Block(Box::new(block));

        let proto_msg = pb::ProtoNetworkMessage::from(&msg);

        let decoded_msg =
            NetworkMessage::try_from(proto_msg).expect("Failed to decode NetworkMessage");

        if let (NetworkMessage::Block(orig_b), NetworkMessage::Block(dec_b)) = (&msg, &decoded_msg)
        {
            assert_eq!(orig_b, dec_b);
        } else {
            panic!("Decoded message is not a Block");
        }
    }

    #[test]
    fn ldf_attestation_message_round_trips_and_refuses_bad_fields() {
        let att = crate::consensus::ldf::aggregate::LdfAttestation {
            lane: crate::consensus::ldf::sig::Lane::B,
            checkpoint_height: 50,
            subject_digest: [3; 32],
            member: [4; 32],
            signature: vec![5; 64],
        };
        let msg = NetworkMessage::LdfAttestation(att.clone());
        let proto_msg = pb::ProtoNetworkMessage::from(&msg);
        match NetworkMessage::try_from(proto_msg).expect("decodes") {
            NetworkMessage::LdfAttestation(decoded) => assert_eq!(decoded, att),
            _ => panic!("Expected LdfAttestation message"),
        }
        let mut bad = pb::ProtoNetworkMessage::from(&msg);
        if let Some(pb::proto_network_message::Payload::LdfAttestation(a)) = bad.payload.as_mut() {
            a.lane = 7;
        }
        assert!(NetworkMessage::try_from(bad).is_err());
        let mut short = pb::ProtoNetworkMessage::from(&msg);
        if let Some(pb::proto_network_message::Payload::LdfAttestation(a)) = short.payload.as_mut()
        {
            a.member = vec![1; 31];
        }
        assert!(NetworkMessage::try_from(short).is_err());
    }

    #[test]
    fn test_domain_commitment_message_conversion() {
        let commitment = crate::domain::DomainCommitment {
            domain_id: 1,
            domain_height: 42,
            domain_block_hash: [1u8; 32],
            parent_domain_block_hash: [2u8; 32],
            state_root: [3u8; 32],
            tx_root: [4u8; 32],
            event_root: [5u8; 32],
            finality_proof_hash: [6u8; 32],
            consensus_kind: crate::domain::ConsensusKind::PoW,
            validator_set_hash: [7u8; 32],
            timestamp_ms: 123,
            sequence: 9,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        let msg = NetworkMessage::DomainCommitment(commitment.clone());
        let proto_msg = pb::ProtoNetworkMessage::from(&msg);
        let decoded_msg =
            NetworkMessage::try_from(proto_msg).expect("Failed to decode DomainCommitment");

        match decoded_msg {
            NetworkMessage::DomainCommitment(decoded) => assert_eq!(decoded, commitment),
            _ => panic!("Expected DomainCommitment message"),
        }
    }

    #[test]
    fn test_verified_domain_commitment_message_conversion() {
        let commitment = crate::domain::DomainCommitment {
            domain_id: 1,
            domain_height: 42,
            domain_block_hash: [1u8; 32],
            parent_domain_block_hash: [2u8; 32],
            state_root: [3u8; 32],
            tx_root: [4u8; 32],
            event_root: [5u8; 32],
            finality_proof_hash: crate::domain::hash_finality_proof(
                &crate::domain::FinalityProof::PoWHeaderChain { headers: vec![] },
            )
            .unwrap(),
            consensus_kind: crate::domain::ConsensusKind::PoW,
            validator_set_hash: [7u8; 32],
            timestamp_ms: 123,
            sequence: 9,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        let payload = crate::domain::VerifiedDomainCommitment {
            commitment: commitment.clone(),
            proof: crate::domain::FinalityProof::PoWHeaderChain { headers: vec![] },
        };
        let msg = NetworkMessage::VerifiedDomainCommitment(payload);
        let proto_msg = pb::ProtoNetworkMessage::from(&msg);
        let decoded_msg =
            NetworkMessage::try_from(proto_msg).expect("Failed to decode VerifiedDomainCommitment");

        match decoded_msg {
            NetworkMessage::VerifiedDomainCommitment(decoded) => {
                assert_eq!(decoded.commitment, commitment);
                match decoded.proof {
                    crate::domain::FinalityProof::PoWHeaderChain { headers } => {
                        assert!(headers.is_empty());
                    }
                    _ => panic!("Expected PoW finality proof"),
                }
            }
            _ => panic!("Expected VerifiedDomainCommitment message"),
        }
    }

    #[test]
    fn test_global_header_message_conversion() {
        let header = crate::consensus::global_block::GlobalBlockHeader {
            version: 1,
            global_height: 7,
            previous_global_hash: [1u8; 32],
            chain_id: 45262,
            timestamp_ms: 456,
            domain_registry_root: [2u8; 32],
            domain_commitment_root: [3u8; 32],
            message_root: [4u8; 32],
            bridge_state_root: [5u8; 32],
            replay_nonce_root: [6u8; 32],
            proposer: None,
            settlement_finality_root: [7u8; 32],
            bud_root: [0u8; 32],
            module_tree_root: [0u8; 32],
            ldf_root: [0u8; 32],
            prev_ldf_root: [0u8; 32],
            final_height: 0,
            finality_policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
            lane_set_roots: crate::consensus::global_block::LaneSetRoots::default(),
            deep_lock_digest: [0u8; 32],
            echo_root: [0u8; 32],
            sidecar_hash: [0u8; 32],
            ai_root: None,
            identity_root: None,
            checkpoint_height: 70,
            external_intake_root: Some([8u8; 32]),
            app_binding_root: Some([9u8; 32]),
            delegation_root: Some([10u8; 32]),
            object_layer_root: Some([11u8; 32]),
            proof_root: Some([12u8; 32]),
            proven_height: 7,
            ulp_domains_root: Some([13u8; 32]),
            finality_certificate_root: Some([14u8; 32]),
        };
        let msg = NetworkMessage::GlobalHeader(header.clone());
        let proto_msg = pb::ProtoNetworkMessage::from(&msg);
        let decoded_msg =
            NetworkMessage::try_from(proto_msg).expect("Failed to decode GlobalHeader");

        match decoded_msg {
            NetworkMessage::GlobalHeader(decoded) => assert_eq!(decoded, header),
            _ => panic!("Expected GlobalHeader message"),
        }
    }

    /// the class survives the wire, and a byte that names no class is
    /// refused rather than read as "no class".
    #[test]
    fn a_cross_domain_message_keeps_its_source_quantum_class_on_the_wire() {
        use crate::crypto::facts::QuantumClass;
        let inner = crate::cross_domain::CrossDomainMessage::new(
            crate::cross_domain::message::CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: 0,
                nonce: 42,
                sender: crate::core::address::Address::zero(),
                recipient: crate::core::address::Address::zero(),
                payload_hash: [9u8; 32],
                kind: crate::cross_domain::MessageKind::BridgeLock,
                expiry_height: 100,
            },
        )
        .with_source_quantum_class(Some(QuantumClass::Classical));
        let proto = cross_domain_message_to_proto(&inner);
        assert_eq!(proto.source_quantum_class, 1);
        let back = proto_to_cross_domain_message(&proto).expect("decodes");
        assert_eq!(back.source_quantum_class, Some(QuantumClass::Classical));
        assert_eq!(back.message_id, inner.message_id);
        assert!(back.verify_id());

        let mut bad = proto;
        bad.source_quantum_class = 9;
        assert!(proto_to_cross_domain_message(&bad).is_err());
    }

    #[test]
    fn test_cross_domain_message_conversion() {
        let msg_inner = crate::cross_domain::CrossDomainMessage::new(
            crate::cross_domain::message::CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: 0,
                nonce: 42,
                sender: crate::core::address::Address::zero(),
                recipient: crate::core::address::Address::zero(),
                payload_hash: [9u8; 32],
                kind: crate::cross_domain::MessageKind::BridgeLock,
                expiry_height: 100,
            },
        );
        let msg = NetworkMessage::CrossDomainMessage(msg_inner.clone());
        let proto_msg = pb::ProtoNetworkMessage::from(&msg);
        let decoded_msg =
            NetworkMessage::try_from(proto_msg).expect("Failed to decode CrossDomainMessage");

        match decoded_msg {
            NetworkMessage::CrossDomainMessage(decoded) => assert_eq!(decoded, msg_inner),
            _ => panic!("Expected CrossDomainMessage"),
        }
    }

    #[test]
    fn oversized_bincode_length_prefix_is_rejected_without_allocation() {
        // 8-byte fixint length prefix claiming 2^62 bytes followed by 4 trailing bytes.
        let mut forged = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40];
        forged.extend_from_slice(&[0xaa; 4]);
        let err = decode_bounded_bincode::<Vec<u8>>(&forged, MAX_WIRE_NESTED_PAYLOAD_BYTES)
            .expect_err("crafted multi-exabyte length prefix must be refused before allocation");
        assert!(
            err.contains("payload-derived budget") || err.contains("payload length"),
            "got: {err}"
        );
    }

    #[test]
    fn bounded_bincode_preserves_zero_tag_option_roundtrip() {
        let value: ([u8; 32], Option<String>) = ([7u8; 32], None);
        let wire = bincode::serialize(&value).expect("serialize");
        let back: ([u8; 32], Option<String>) =
            decode_bounded_bincode(&wire, MAX_WIRE_NESTED_PAYLOAD_BYTES)
                .expect("zero-tag Option::None must round-trip under the bounded decoder");
        assert_eq!(back, value);
    }

    #[test]
    fn nested_bincode_blobs_past_the_wire_ceiling_are_refused() {
        let oversize = vec![0u8; MAX_WIRE_NESTED_PAYLOAD_BYTES + 1];
        let err =
            decode_bounded_bincode::<u8>(&oversize, MAX_WIRE_NESTED_PAYLOAD_BYTES).unwrap_err();
        assert!(err.contains("payload length"));
    }

    #[test]
    fn nested_json_blobs_past_the_wire_ceiling_are_refused() {
        let oversize = vec![b'{'; MAX_WIRE_NESTED_PAYLOAD_BYTES + 1];
        let err = decode_bounded_json::<serde_json::Value>(&oversize, "test json").unwrap_err();
        assert!(err.contains("exceeds size limit"));
    }

    #[test]
    fn finality_cert_sync_messages_roundtrip_and_reject_malformed_missing() {
        let req = NetworkMessage::GetFinalityCert {
            checkpoint_height: 30,
        };
        let req_bytes = req.to_bytes();
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&req_bytes),
            Ok(NetworkMessage::GetFinalityCert {
                checkpoint_height: 30
            })
        ));

        let resp_found = NetworkMessage::FinalityCertResponse {
            found: true,
            epoch: 1,
            checkpoint_height: 50,
            checkpoint_hash: "aa".repeat(32),
            agg_sig_bls: vec![1u8; 48],
            bitmap: vec![0b0111],
            set_hash: "bb".repeat(32),
            scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
            seat_table_version: 2,
        };
        let resp_bytes = resp_found.to_bytes();
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&resp_bytes),
            Ok(NetworkMessage::FinalityCertResponse {
                found: true,
                epoch: 1,
                checkpoint_height: 50,
                seat_table_version: 2,
                ..
            })
        ));

        let resp_missing = NetworkMessage::FinalityCertResponse {
            found: false,
            epoch: 0,
            checkpoint_height: 0,
            checkpoint_hash: String::new(),
            agg_sig_bls: Vec::new(),
            bitmap: Vec::new(),
            set_hash: String::new(),
            scheme_id: String::new(),
            seat_table_version: 0,
        };
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&resp_missing.to_bytes()),
            Ok(NetworkMessage::FinalityCertResponse { found: false, .. })
        ));

        let malformed = pb::ProtoNetworkMessage {
            payload: Some(pb::proto_network_message::Payload::FinalityCertResponse(
                pb::ProtoFinalityCertResponse {
                    found: false,
                    cert: Some(pb::ProtoFinalityCert::default()),
                },
            )),
        };
        assert!(NetworkMessage::try_from(malformed).is_err());
    }

    #[test]
    fn nested_json_decode_rejects_oversized_payload_before_json_parse() {
        let oversized = vec![b' '; MAX_WIRE_NESTED_PAYLOAD_BYTES + 1];
        let err = decode_bounded_json::<crate::domain::DomainCommitment>(&oversized, "payload")
            .unwrap_err();
        assert!(
            err.contains("exceeds size limit"),
            "expected size limit refusal, got: {err}"
        );
    }

    /// A signed transaction survives the network codec unchanged.
    fn crosses_the_wire(mut tx: Transaction) {
        let keypair = KeyPair::generate().unwrap();
        tx.from = Address::from(keypair.public_key_bytes());
        tx.sign(&keypair);
        let decoded = Transaction::try_from(pb::ProtoTransaction::from(&tx))
            .unwrap_or_else(|e| panic!("a signed transaction does not decode: {e}"));
        assert_eq!(decoded, tx);
        assert_eq!(decoded.hash, tx.hash);
    }

    /// The hub wraps every domain commitment it takes in into a settlement
    /// transaction and puts it in a block, so peers decode it from the
    /// wire. A commitment that delivers no hub message - the common case -
    /// and an echo with no delivery root must decode as they were written:
    /// `bincode` is not self describing, and a field skipped while empty
    /// shortens the payload, so the reader runs into the proof behind it.
    #[test]
    fn a_domain_commitment_without_deliveries_crosses_the_wire() {
        use crate::domain::types::{ConsensusKind, DomainCommitment, HubEcho};
        let commitment = DomainCommitment {
            domain_id: 4242,
            domain_height: 7,
            domain_block_hash: [1; 32],
            parent_domain_block_hash: [2; 32],
            state_root: [3; 32],
            tx_root: [4; 32],
            event_root: [5; 32],
            finality_proof_hash: [6; 32],
            consensus_kind: ConsensusKind::PoA,
            validator_set_hash: [7; 32],
            timestamp_ms: 1_700_000_000_000,
            sequence: 3,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: Some(HubEcho {
                hub_chain_id: 45261,
                checkpoint_height: 10,
                checkpoint_hash: [8; 32],
                certificate_digest: [9; 32],
                delivered_root: [0; 32],
            }),
            echo_opening: None,
            delivered: Vec::new(),
        };
        let submit = |commitment: DomainCommitment| {
            Transaction::new_with_chain_id(
                Address::zero(),
                Address::zero(),
                0,
                0,
                1,
                Vec::new(),
                45261,
                TransactionType::Settlement(
                    crate::settlement::domains::SettlementTx::SubmitCommitment(Box::new(
                        crate::domain::types::VerifiedDomainCommitment {
                            commitment,
                            proof: crate::domain::finality_adapter::FinalityProof::Raw(vec![
                                1, 2, 3,
                            ]),
                        },
                    )),
                ),
            )
        };
        crosses_the_wire(submit(commitment.clone()));
        let mut delivering = commitment;
        delivering.delivered = vec![[0xAB; 32]];
        if let Some(echo) = delivering.hub_echo.as_mut() {
            echo.delivered_root = [0xCD; 32];
        }
        crosses_the_wire(submit(delivering));
    }

    /// A proof-carrying transaction whose binding proof names no archive
    /// object decodes as it was written, for the same reason.
    #[test]
    fn a_binding_proof_without_an_archive_crosses_the_wire() {
        use crate::settlement::binding_proof::{
            BindingProof, CommitmentPointer, Opening, OpeningScheme, ProofAttachment,
        };
        let proof = BindingProof {
            domain: 7,
            height: 12,
            kind: crate::settlement::registries::FactKind::StateRoot,
            subject: [1; 32],
            value_hash: [2; 32],
            opening: Opening {
                scheme: OpeningScheme::CommitmentRoot,
                bytes: Vec::new(),
            },
            commitment: CommitmentPointer {
                sequence: 4,
                block_hash: [3; 32],
            },
            archive: None,
        };
        for archive in [None, Some([4; 32])] {
            let mut tx =
                Transaction::new_with_fee(Address::zero(), Address::zero(), 0, 1, 1, Vec::new());
            tx.proofs = vec![
                ProofAttachment::Binding(Box::new(BindingProof {
                    archive,
                    ..proof.clone()
                })),
                ProofAttachment::Fact([5; 32]),
            ];
            crosses_the_wire(tx);
        }
    }
}
