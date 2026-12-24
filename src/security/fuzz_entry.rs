//! The bodies of the fuzz targets that reach consensus decoders.
//!
//! Each function takes the bytes a peer, a relayer or a transaction sender
//! controls and drives them through the same function the node calls, then
//! checks a property that must hold for every input: no panic, the same
//! answer twice, a refusal that writes nothing, an encoding that is the only
//! encoding. They live in the library, not in `fuzz/fuzz_targets/`, so the
//! committed seed corpora replay through exactly this code on the stable
//! toolchain in every test run (`src/tests/fuzz_entry_seeds.rs`), and a
//! libFuzzer run only adds inputs.
//!
//! A property that fails panics: that is how libFuzzer records a finding.
//!
//! WIRING: library - the fuzz crate calls each function from
//! `fuzz/fuzz_targets/`, and `src/tests/fuzz_entry_seeds.rs` replays the
//! committed seeds through them; no node path calls them.

use crate::core::chain_config::Network;
use crate::core::transaction::TransactionType;
use crate::cross_domain::external::intake::AdapterSpec;
use crate::cross_domain::external::spec::{DomainKey, RawConsensusEvidence, VerificationPolicy};
use crate::domain::finality_adapter::{
    AiInferenceFinalityAdapter, BftFinalityAdapter, BitcoinSpvFinalityAdapter, DagFinalityAdapter,
    DomainFinalityAdapter, FinalityProof, FinalityStatus, PoAFinalityAdapter, PoSFinalityAdapter,
    PoWHeaderChainFinalityAdapter, PohFinalityAdapter, PospaceFinalityAdapter, ZkFinalityAdapter,
};
use crate::domain::types::{ConsensusKind, DomainCommitment};
use crate::network::bounded_bincode::decode_bounded_bincode;
use crate::network::protocol::{NetworkMessage, MAX_TX_SIZE};
use crate::network::witness_protocol::{WitnessRequest, WitnessResponse};

/// The first `u32` (little-endian) of `data` is the length of a bincode
/// header; whatever follows the header is returned as the raw tail.
fn split_header(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let header = data.get(4..4usize.checked_add(len)?)?;
    Some((header, data.get(4 + len..)?))
}

/// The BUDL-2 lane verifier on untrusted bytes: which small row (the shape of
/// `BUDL2_L5_W8` or of the D3 device), a public key, the era, the role, the
/// slot, then a signature. Returns whether the signature was accepted.
///
/// Properties: nothing panics, the encoding of a signature is its only one,
/// and the two verifiers of the slot rule agree.
///
/// WIRING: called by `fuzz/fuzz_targets/fuzz_budl_verify.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
#[must_use]
pub fn budl_verify(data: &[u8]) -> bool {
    use budlum_budl::params::{ParamsTestFastL3W8, ParamsTestFastW8};
    match data.split_first() {
        Some((row, rest)) if row & 1 == 0 => budl_row_verify::<ParamsTestFastW8>(rest),
        Some((_, rest)) => budl_row_verify::<ParamsTestFastL3W8>(rest),
        None => false,
    }
}

fn budl_row_verify<P: budlum_budl::BudlParams>(data: &[u8]) -> bool {
    use budlum_budl::sign::{verify_in_slot_range, verify_role, BudlPublicKey, BudlSignature};
    use budlum_budl::{EpochWindow, Shake256Hash};
    let Some((key, rest)) = data.split_at_checked(16 + P::N) else {
        return false;
    };
    let Some(([era, role, slot @ ..], body)) = rest.split_first_chunk::<10>() else {
        return false;
    };
    let Ok((param, root)) = BudlPublicKey::<P>::split_bytes(key) else {
        return false;
    };
    let (era, role) = (u64::from(*era), u64::from(role & 1));
    let slot = u64::from_le_bytes(*slot) % 4096;
    let public = BudlPublicKey::<P>::from_parts_in_era(param, root, EpochWindow(1), P::NAME, era)
        .with_roles(2);
    let Ok(sig) = BudlSignature::<P>::from_bytes(body) else {
        return false;
    };
    assert_eq!(sig.to_bytes(), body, "a signature reads from two encodings");
    let message: &[u8] = b"fuzz";
    let accepted = verify_role::<Shake256Hash, P>(&public, slot, role, message, &sig).is_ok();
    let in_range =
        verify_in_slot_range::<Shake256Hash, P>(&public, role, slot, slot, message, &sig).is_ok();
    assert_eq!(accepted, in_range, "the two slot verifiers disagree");
    accepted
}

/// The LMS verifier of lane B on untrusted bytes: an RFC 8554 public key of
/// either one-time type, a message of 64 bytes (fewer when the input ends
/// first), then a signature. Returns whether the signature was accepted.
///
/// Properties: nothing panics, a key has one encoding, and an accepted
/// signature names the leaf it was accepted for.
///
/// WIRING: called by `fuzz/fuzz_targets/fuzz_lms_verify.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
#[must_use]
pub fn lms_verify(data: &[u8]) -> bool {
    use budlum_budl::lms::{signature_leaf, verify, LmsPublicKey, PUBLIC_KEY_LEN};
    let Some((key, rest)) = data.split_at_checked(PUBLIC_KEY_LEN) else {
        return false;
    };
    let Ok(public) = LmsPublicKey::from_bytes(key) else {
        return false;
    };
    assert_eq!(public.to_bytes(), *key, "a key reads from two encodings");
    let (message, signature) = rest.split_at(rest.len().min(64));
    let leaf = signature_leaf(signature);
    match verify(&public, message, signature) {
        Ok(accepted) => {
            assert_eq!(leaf.ok(), Some(accepted), "accepted for another leaf");
            true
        }
        Err(_) => false,
    }
}

/// One external-adapter family, the evidence envelope and the payload,
/// mutated separately.
///
/// The header is `(AdapterSpec, VerificationPolicy, RawConsensusEvidence)` in
/// bincode; a non-empty tail replaces the evidence payload, so the payload
/// bytes are fuzzed without the envelope's length framing in the way. The
/// spec is fuzzed too: building an adapter from a registration is itself
/// reached from a transaction.
///
/// Properties: building, describing, probing and verifying never panic;
/// `verify` answers the same twice; an accepted payload proves the height and
/// root its envelope declares and carries the envelope's own identity, so a
/// mutated golden is either refused or proves what the golden proved;
/// evidence that names another adapter id is refused by every family.
///
/// WIRING: called by `fuzz/fuzz_targets/external_adapter_verify.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
pub fn external_adapter_verify(data: &[u8]) {
    let Some((header, tail)) = split_header(data) else {
        return;
    };
    let Ok((spec, policy, mut evidence)) = decode_bounded_bincode::<(
        AdapterSpec,
        VerificationPolicy,
        RawConsensusEvidence,
    )>(header, MAX_TX_SIZE) else {
        return;
    };
    if !tail.is_empty() {
        evidence.payload = tail.to_vec();
    }
    let bls = matches!(spec, AdapterSpec::EthereumSync { .. })
        .then(crate::cross_domain::external::IntakeState::production_bls);
    let adapter = spec.build(bls, None);
    let descriptor = adapter.descriptor();
    let _ = adapter.fault_probes();
    let _ = adapter.golden_evidence();

    let verdict = adapter.verify(&evidence, &policy);
    let first = format!("{verdict:?}");
    let second = format!("{:?}", adapter.verify(&evidence, &policy));
    assert_eq!(
        first, second,
        "external adapter verdict is not deterministic"
    );
    if let Ok(att) = verdict {
        assert!(
            !policy.require_declared_match
                || (att.height, att.state_root)
                    == (evidence.declared_height, evidence.declared_root),
            "{} accepted evidence that proves something its envelope does not declare",
            descriptor.name
        );
        assert_eq!(att.adapter, descriptor.id);
        assert_eq!(
            att.domain,
            DomainKey::from_parts(&descriptor.id, &evidence.network)
        );
        assert_eq!(att.evidence_digest, evidence.digest());
        assert_eq!(att.evidence_version, evidence.evidence_version);
        assert!(descriptor
            .accepted_evidence_versions
            .contains(&att.evidence_version));
    }

    let mut foreign = evidence;
    foreign.adapter = descriptor.id;
    foreign.adapter.0[0] ^= 1;
    assert!(
        adapter.verify(&foreign, &policy).is_err(),
        "{} accepted evidence addressed to another adapter",
        descriptor.name
    );
}

/// The in-tree adapter settlement selects for a domain kind, by the same
/// rule (`settlement::domains`, the adapter match in commitment finality).
pub(crate) fn in_tree_adapter(
    kind: &ConsensusKind,
    spv: bool,
) -> Option<Box<dyn DomainFinalityAdapter>> {
    Some(match kind {
        ConsensusKind::PoW if spv => Box::new(BitcoinSpvFinalityAdapter),
        ConsensusKind::PoW => Box::new(PoWHeaderChainFinalityAdapter),
        ConsensusKind::PoS => Box::new(PoSFinalityAdapter),
        ConsensusKind::PoA => Box::new(PoAFinalityAdapter::default()),
        ConsensusKind::Bft => Box::new(BftFinalityAdapter::default()),
        ConsensusKind::Zk => Box::new(ZkFinalityAdapter),
        ConsensusKind::Dag => Box::new(DagFinalityAdapter),
        ConsensusKind::Poh => Box::new(PohFinalityAdapter),
        ConsensusKind::Pospace => Box::new(PospaceFinalityAdapter),
        ConsensusKind::AiInference => Box::new(AiInferenceFinalityAdapter),
        ConsensusKind::Custom(_) => return None,
    })
}

/// A finality proof and the commitment it is offered for, against the
/// in-tree adapter of every domain kind.
///
/// The header is `(ConsensusKind, bool, u64, DomainCommitment, FinalityProof)`
/// in bincode (the flag picks the Bitcoin SPV adapter for a `PoW` domain, the
/// number is the domain's chain id); the domain itself is the registry default for that kind and adapter, which is
/// what a fresh registration starts from.
///
/// Properties: no panic; the same verdict twice; raw bytes and a commitment
/// for another domain never finalize.
///
/// WIRING: called by `fuzz/fuzz_targets/finality_proof_verify.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
pub fn finality_proof_verify(data: &[u8]) {
    let Some((header, _)) = split_header(data) else {
        return;
    };
    let Ok((kind, spv, domain_chain_id, commitment, proof)) =
        decode_bounded_bincode::<(ConsensusKind, bool, u64, DomainCommitment, FinalityProof)>(
            header,
            MAX_TX_SIZE,
        )
    else {
        return;
    };
    let Some(adapter) = in_tree_adapter(&kind, spv) else {
        return;
    };
    let domain = crate::domain::plugin::default_domain(
        commitment.domain_id,
        kind,
        domain_chain_id,
        adapter.adapter_name(),
        1,
    );
    let registry = crate::core::account::AccountState::new().scheme_registry;
    let first = adapter.verify_finality_in(&registry, &domain, &commitment, &proof);
    let second = adapter.verify_finality_in(&registry, &domain, &commitment, &proof);
    assert_eq!(
        format!("{first:?}"),
        format!("{second:?}"),
        "in-tree finality verdict is not deterministic"
    );
    if matches!(proof, FinalityProof::Raw(_)) {
        assert!(
            !matches!(first, Ok(FinalityStatus::Finalized)),
            "{} finalized raw bytes",
            adapter.adapter_name()
        );
    }
    let mut elsewhere = domain;
    elsewhere.id = elsewhere.id.wrapping_add(1);
    assert!(
        !matches!(
            adapter.verify_finality_in(&registry, &elsewhere, &commitment, &proof),
            Ok(FinalityStatus::Finalized)
        ),
        "{} finalized a commitment for another domain",
        adapter.adapter_name()
    );
}

/// A settlement or external-domain transaction payload, decoded the way the
/// wire decodes a transaction-type payload, then run through its door on the
/// testnet chain id against a state where the sender can pay.
///
/// Properties: no panic; a decoded payload re-encodes to bytes that decode
/// to the same encoding; a refused transaction leaves the state root as it
/// was, which both doors promise ("a refused transaction changes nothing").
///
/// WIRING: called by `fuzz/fuzz_targets/settlement_door_execute.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
pub fn settlement_door_execute(data: &[u8]) {
    let Ok(tx_type) = decode_bounded_bincode::<TransactionType>(data, MAX_TX_SIZE) else {
        return;
    };
    let encode = |value: &TransactionType| {
        bincode::serialize(value)
            .unwrap_or_else(|e| panic!("a decoded transaction type does not encode: {e}"))
    };
    let encoded = encode(&tx_type);
    let again: TransactionType = decode_bounded_bincode(&encoded, MAX_TX_SIZE)
        .unwrap_or_else(|e| panic!("a decoded transaction type does not decode again: {e}"));
    assert_eq!(
        encode(&again),
        encoded,
        "transaction type encoding is not stable"
    );

    let sender = crate::core::address::Address::from([0x5au8; 32]);
    let chain_id = Network::Testnet.chain_id().value();
    let mut state = crate::core::account::AccountState::new();
    state
        .try_mint_balance(&sender, 1_000_000_000_000)
        .unwrap_or_else(|e| panic!("the fuzz state cannot fund its sender: {e}"));
    let before = state.calculate_state_root();
    let refused = match &tx_type {
        TransactionType::Settlement(tx) => {
            let ctx = crate::settlement::domains::SettlementTxContext {
                sender,
                chain_id,
                fee: 1,
                bls: crate::cross_domain::external::IntakeState::production_bls,
            };
            crate::settlement::domains::execute_settlement_tx(&mut state, &ctx, tx).is_err()
        }
        TransactionType::ExternalDomain(tx) => {
            let ctx = crate::cross_domain::external::ExternalDomainTxContext {
                sender,
                chain_id,
                fee: 1,
                bls: crate::cross_domain::external::IntakeState::production_bls,
            };
            crate::cross_domain::external::execute_external_domain_tx(&mut state, &ctx, tx).is_err()
        }
        _ => return,
    };
    if refused {
        assert_eq!(
            state.calculate_state_root(),
            before,
            "a refused settlement or external-domain transaction wrote state"
        );
    }
}

/// Bytes off the wire: a gossip message, a witness request or a witness
/// response, chosen by the first byte.
///
/// Properties: no panic; the gossip decoder accepts only the encoding
/// `NetworkMessage::to_bytes` produces (dedup keys hash the raw bytes, so a
/// second encoding of one message is a replay that looks new); each witness
/// codec accepts only what its encoder writes.
///
/// WIRING: called by `fuzz/fuzz_targets/network_message_decode.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
pub fn network_message_decode(data: &[u8]) {
    let Some((&selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => {
            let _ = NetworkMessage::wire_is_handshake(bytes);
            let _ = NetworkMessage::agg_frame_verification_units(bytes);
            if let Ok(message) = NetworkMessage::from_bytes_validated(bytes) {
                assert_eq!(
                    message.to_bytes(),
                    bytes,
                    "an accepted gossip message has a second encoding"
                );
            }
        }
        1 => {
            if let Some(request) = WitnessRequest::decode(bytes) {
                assert_eq!(request.encode(), bytes, "witness request is not canonical");
            }
        }
        _ => {
            if let Some(response) = WitnessResponse::decode(bytes) {
                assert_eq!(
                    response.encode(),
                    bytes,
                    "witness response is not canonical"
                );
            }
        }
    }
}

/// The records a stranger hands over outside the gossip envelope: account
/// signatures and policy openings, lane keys and LDF certificates, grant rows
/// and capsules, the two contract-call envelopes, and the addresses a person
/// pastes. The first byte chooses the reader.
///
/// Properties: no panic; what a signature, a digest or a file name stands on
/// has one encoding, the one its writer makes; an address that was read prints
/// as text that reads back to the same address.
///
/// WIRING: called by `fuzz/fuzz_targets/record_decode.rs` and by
/// `src/tests/fuzz_entry_seeds.rs`.
pub fn record_decode(data: &[u8]) {
    let Some((&selector, bytes)) = data.split_first() else {
        return;
    };
    if let Some(again) = record_encoding(selector, bytes) {
        assert_eq!(again, bytes, "record {selector} has a second encoding");
    } else if let Ok(text) = std::str::from_utf8(bytes) {
        pasted_text_decode(text);
    }
}

/// The encoding of the record `bytes` read as, `None` when they do not read.
pub(crate) fn record_encoding(selector: u8, bytes: &[u8]) -> Option<Vec<u8>> {
    use crate::bud::grants::{Capsule, GrantRow};
    use crate::consensus::ldf::certificate::LdfCertificate;
    use crate::consensus::ldf::sig::LaneKey;
    use crate::crypto::auth_policy::{PolicyOpening, PolicyWitness, WitnessLayout};
    use crate::execution::coordinator::stateful_contract::StatefulContractEnvelope;
    use crate::execution::coordinator::UelTx;
    match selector {
        0 => PolicyOpening::decode(bytes).ok().map(|v| v.encode()),
        1 => {
            // A witness is read under the layout its policy asks for; both
            // legs and two devices is the largest one.
            let layout = WitnessLayout {
                classical: true,
                lattice: 48,
                lattice_key: 16,
                devices: 2,
            };
            let device = |tag: u32| (tag < 4).then_some(24);
            PolicyWitness::decode(bytes, &layout, &device)
                .ok()
                .map(|v| v.encode())
        }
        2 => LaneKey::from_bytes(bytes).ok().map(|v| v.to_bytes()),
        3 => LdfCertificate::from_wire(bytes, 64)
            .ok()
            .and_then(|v| v.to_wire().ok()),
        4 => GrantRow::from_bytes(bytes)
            .ok()
            .map(|v| v.to_bytes().to_vec()),
        5 => Capsule::from_bytes(bytes).ok().map(|v| v.to_bytes()),
        6 => UelTx::decode(bytes).ok().map(|v| uel_encoding(&v)),
        7 => StatefulContractEnvelope::decode(bytes)
            .ok()
            .map(|v| v.encode()),
        _ => None,
    }
}

/// The envelope `UelTx::decode` reads `tx` from. Senders build it in their own
/// clients, so the chain has no writer of its own to compare with.
pub(crate) fn uel_encoding(tx: &crate::execution::coordinator::UelTx) -> Vec<u8> {
    use crate::execution::coordinator::{UelAction, UEL_TX_WIRE_MAGIC};
    let mut out = UEL_TX_WIRE_MAGIC.to_vec();
    let list = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(bytes);
    };
    out.extend(tx.tx_hash);
    out.extend(tx.sender.as_bytes());
    out.extend(tx.nonce.to_le_bytes());
    out.push(tx.ee.0);
    match &tx.action {
        UelAction::Deploy { code, salt } => {
            out.push(0);
            list(&mut out, code);
            out.extend(salt);
        }
        UelAction::Call { target, input } => {
            out.push(1);
            list(&mut out, target);
            list(&mut out, input);
        }
    }
    out.extend(tx.value_attos.to_le_bytes());
    out.extend(tx.gas_limit_bgu.to_le_bytes());
    out.extend(tx.max_fee_per_bgu_attos.to_le_bytes());
    out.extend(tx.max_priority_fee_per_bgu_attos.to_le_bytes());
    list(&mut out, &tx.auth.policy_keys);
    list(&mut out, &tx.auth.signature);
    out
}

/// Every reader of pasted text, on one text.
fn pasted_text_decode(text: &str) {
    use crate::unification::interop::AccountId;
    use crate::unification::payment_router::UniversalPaymentRequestUri;
    use crate::unification::storage_fabric::UniversalContentUri;
    if let Ok(request) = UniversalPaymentRequestUri::decode_canonical(text) {
        assert_eq!(request.encode_canonical().ok().as_deref(), Some(text));
    }
    if let Ok(account) = AccountId::parse(text) {
        assert_eq!(account.to_string(), text, "an account id has one text");
        let _ = account.address_bytes();
    }
    if let Ok(uri) = UniversalContentUri::parse(text) {
        let canonical = uri.canonical_string();
        assert_eq!(
            UniversalContentUri::parse(&canonical),
            Ok(uri),
            "{canonical}"
        );
    }
    if let Ok(link) = crate::bud::embed::EmbeddedLink::parse(text) {
        assert_eq!(
            crate::bud::embed::EmbeddedLink::from_bytes(&link.to_bytes()),
            Ok(link)
        );
    }
    let host = crate::web_gateway::host::parse_host(text, "budlum.site");
    assert_eq!(
        host,
        crate::web_gateway::host::parse_host(&text.to_ascii_lowercase(), "budlum.site"),
        "a host name has no case"
    );
    let _ = crate::web_gateway::object_views::parse_object_view(text);
    let _ = crate::web_gateway::content_path::parse_bud_path(text);
    let _ = crate::web_gateway::manifest::SiteManifest::from_json_bytes(text.as_bytes());
}
