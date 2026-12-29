//! The EVM family, the first family.
//!
//! * Addresses are 20 bytes, shown with the EIP-55 checksum.
//! * A fungible class is an ERC-20; a unique class is an ERC-721 and each
//!   asset is its `tokenId` (32 bytes, big-endian).
//! * The endpoint is `BudlumSettlementEndpoint.sol`. Its events carry every
//!   field in `data` (nothing indexed) so one ABI decode reads them all;
//!   `topics[0]` is the Keccak-256 of the event signature.
//! * The state root is in the finalized execution header, so the class slice
//!   is read with `eth_getProof` (`AccountAndStorageProof`).
//! * The upgrade authority is the EIP-1967 admin slot of the class contract.
//!
//! The Ethereum finality leg (sync committee) depends on the succinct finality proof; until it
//! lands the endpoint's `release` stays closed and only the escape opens.
//!
//! WIRING: the block executor reaches this module through the
//! `SettlementTx::ObjectLayer(Box<ObjectLayerTx>)` door, and RPC reads it
//! through `bud_getCharter`, `bud_getAssetClass`, `bud_getAsset` and the
//! other object-layer read methods. Both land in a later step; until then
//! the state is held by `SettlementRegistries::object_layer` and closed on
//! the testnet by `ACTIVATION`.

use crate::core::address::Address;
use crate::cross_domain::evm::account_proof;
use crate::cross_domain::external::spec::{FinalityKind, TimeUnit};
use crate::domain::types::Hash32;
use crate::object_layer::charter::CharterRefusal;
use crate::object_layer::family::encoding::{
    abi_address, abi_bytes, abi_u128, abi_word, eip55, keccak256,
};
use crate::object_layer::family::{
    expect_len, source_digest, AssetKind, CanonicalBuild, DevChain, EndpointEvent, FamilyContext,
    FamilyError, FamilyFinality, FamilyProfile, HomeVmFamily, RawEndpointEvent, SliceReadRule,
};
use crate::object_layer::ids::DepartureId;
use crate::object_layer::registry::{HomeSliceProof, Refusal};
use crate::object_layer::rule::{ClassSlice, TemplateId};

pub(crate) const ARRIVE_SIGNATURE: &str = "Arrive(uint8,address,uint256,uint256,address,bytes32)";
pub(crate) const HOME_CALL_SIGNATURE: &str = "HomeCall(address,uint64,bytes)";
pub(crate) const RELEASED_SIGNATURE: &str = "Released(bytes32)";
pub(crate) const ESCAPED_SIGNATURE: &str = "Escaped(uint8,address,uint256,address)";
pub(crate) const UPGRADE_AUTHORITY_FIELD: &str = "eip1967.admin";

const ENDPOINT_PATH: &str = "contracts/object-layer/BudlumSettlementEndpoint.sol";
const VERIFIER_PATH: &str = "contracts/object-layer/BudlumFinalityVerifier.sol";
const ENDPOINT_SOURCE: &[u8] =
    include_bytes!("../../../contracts/object-layer/BudlumSettlementEndpoint.sol");
const VERIFIER_SOURCE: &[u8] =
    include_bytes!("../../../contracts/object-layer/BudlumFinalityVerifier.sol");

pub struct EvmFamily;

fn kind_word(word: &[u8; 32]) -> Result<AssetKind, FamilyError> {
    let (low, high) = word
        .split_last()
        .ok_or(FamilyError::Malformed("empty word"))?;
    if high.iter().any(|b| *b != 0) {
        return Err(FamilyError::Malformed("uint8 word has dirty high bytes"));
    }
    AssetKind::from_code(*low).ok_or(FamilyError::Malformed("unknown asset kind"))
}

fn native_id(kind: AssetKind, word: [u8; 32]) -> Result<Vec<u8>, FamilyError> {
    match kind {
        AssetKind::Fungible if word == [0u8; 32] => Ok(Vec::new()),
        AssetKind::Fungible => Err(FamilyError::Malformed("a fungible event carries tokenId 0")),
        AssetKind::Unique => Ok(word.to_vec()),
    }
}

fn exact_words(data: &[u8], words: usize) -> Result<(), FamilyError> {
    expect_len(data, words * 32)
}

/// Decimal display of a 256-bit big-endian integer.
#[must_use]
pub(crate) fn uint256_decimal(be: &[u8]) -> String {
    let mut n = be.to_vec();
    let mut digits = Vec::new();
    while n.iter().any(|b| *b != 0) {
        let mut rem: u32 = 0;
        for byte in &mut n {
            let cur = (rem << 8) | u32::from(*byte);
            *byte = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

impl FamilyProfile for EvmFamily {
    fn verify_home_code_entry(
        &self,
        _chain_reference: &str,
        address: &[u8],
        expected_code_hash: Hash32,
        state_root: Hash32,
        proof_nodes: &[Vec<u8>],
    ) -> Result<(), CharterRefusal> {
        if proof_nodes.is_empty() {
            return Err(CharterRefusal::ProofDisagrees);
        }
        let addr20: [u8; 20] = address.try_into().map_err(|_| CharterRefusal::BadAddress)?;
        let acct = account_proof::verify_account(proof_nodes, &state_root, &addr20)
            .map_err(|_| CharterRefusal::ProofDisagrees)?;
        if acct.code_hash != expected_code_hash {
            return Err(CharterRefusal::ProofDisagrees);
        }
        Ok(())
    }

    fn verify_home_slice_proof(
        &self,
        _chain_reference: &str,
        contract: &[u8],
        slice: &ClassSlice,
        proof: &HomeSliceProof,
    ) -> Result<(), Refusal> {
        let addr20: [u8; 20] = contract.try_into().map_err(|_| Refusal::UnprovenEvent)?;
        let acct = account_proof::verify_account(
            &proof.contract_account_proof,
            &proof.state_root,
            &addr20,
        )
        .map_err(|_| Refusal::UnprovenEvent)?;
        if proof.storage_proofs.len() != slice.len() {
            return Err(Refusal::UnprovenEvent);
        }
        let mut verified_slots = std::collections::BTreeMap::<[u8; 32], [u8; 32]>::new();
        for (slot, expected_val, nodes) in &proof.storage_proofs {
            let proven = account_proof::verify_storage(nodes, &acct.storage_root, slot)
                .map_err(|_| Refusal::UnprovenEvent)?
                .unwrap_or([0u8; 32]);
            if proven != *expected_val {
                return Err(Refusal::UnprovenEvent);
            }
            if verified_slots.insert(*slot, proven).is_some() {
                return Err(Refusal::UnprovenEvent);
            }
        }
        // EIP-1967 admin storage slot: bytes32(uint256(keccak256('eip1967.proxy.admin')) - 1).
        const PROXY_ADMIN_STORAGE_SLOT: [u8; 32] = [
            0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6,
            0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85,
            0x0b, 0x5d, 0x61, 0x03,
        ];
        // Bind EVERY key/value in `slice` to a unique proven storage slot under
        // `acct.storage_root`, never leaving arbitrary rule/pause/program entries
        // unproven or allowing non-canonical keys to shadow `eip1967.admin`.
        let mut matched_slots = std::collections::BTreeSet::<[u8; 32]>::new();
        for (field, val) in slice {
            let expected_slot = if field == self.upgrade_authority_field() {
                PROXY_ADMIN_STORAGE_SLOT
            } else {
                let resolved = if let Some(hex_str) = field.strip_prefix("0x") {
                    if !hex_str
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(Refusal::UnprovenEvent);
                    }
                    let decoded = hex::decode(hex_str).map_err(|_| Refusal::UnprovenEvent)?;
                    let slot: [u8; 32] = decoded.try_into().map_err(|_| Refusal::UnprovenEvent)?;
                    slot
                } else if field == "0"
                    || (field
                        .bytes()
                        .next()
                        .is_some_and(|b| (b'1'..=b'9').contains(&b))
                        && field.bytes().all(|b| b.is_ascii_digit()))
                {
                    let slot_num = field.parse::<u128>().map_err(|_| Refusal::UnprovenEvent)?;
                    let mut w = [0u8; 32];
                    if let Some(tail) = w.get_mut(16..) {
                        tail.copy_from_slice(&slot_num.to_be_bytes());
                    }
                    w
                } else {
                    keccak256(field.as_bytes())
                };
                if resolved == PROXY_ADMIN_STORAGE_SLOT {
                    return Err(Refusal::UnprovenEvent);
                }
                resolved
            };
            if !matched_slots.insert(expected_slot) {
                return Err(Refusal::UnprovenEvent);
            }
            let Some(proven_word) = verified_slots.get(&expected_slot) else {
                return Err(Refusal::UnprovenEvent);
            };
            let matches_word = if val.is_empty() {
                *proven_word == [0u8; 32]
            } else if val.len() == 32 {
                proven_word.as_slice() == val.as_slice()
            } else if val.len() < 32 {
                let pad = 32 - val.len();
                proven_word
                    .get(..pad)
                    .is_some_and(|head| head.iter().all(|b| *b == 0))
                    && proven_word.get(pad..) == Some(val.as_slice())
            } else {
                // Multi-word slice values (e.g. rule bytecode) commit via keccak256.
                *proven_word == keccak256(val)
            };
            if !matches_word {
                return Err(Refusal::UnprovenEvent);
            }
        }
        Ok(())
    }

    fn family(&self) -> HomeVmFamily {
        HomeVmFamily::Evm
    }

    fn name(&self) -> &'static str {
        "evm"
    }

    fn caip2_namespace(&self) -> &'static str {
        "eip155"
    }

    fn asset_namespace(&self, kind: AssetKind) -> &'static str {
        match kind {
            AssetKind::Fungible => "erc20",
            AssetKind::Unique => "erc721",
        }
    }

    fn finality(&self) -> FamilyFinality {
        FamilyFinality {
            adapter: "external-domain-finality-v1",
            evidence: "ethereum-beacon-finalized-checkpoint",
            kind: FinalityKind::ProtocolFinality,
            time_unit: TimeUnit::Slot,
        }
    }

    fn translate_event(
        &self,
        _ctx: &FamilyContext<'_>,
        raw: &RawEndpointEvent,
    ) -> Result<EndpointEvent, FamilyError> {
        if raw.topics.len() != 1 || raw.topics[0].len() != 32 || !raw.attributes.is_empty() {
            return Err(FamilyError::UnknownEvent);
        }
        let topic = raw.topics[0].as_slice();
        let d = &raw.data;
        if topic == keccak256(ARRIVE_SIGNATURE.as_bytes()) {
            exact_words(d, 6)?;
            let kind = kind_word(&abi_word(d, 0)?)?;
            let amount = abi_u128(&abi_word(d, 3)?)?;
            if kind == AssetKind::Unique && amount != 1 {
                return Err(FamilyError::Malformed("a unique arrival carries amount 1"));
            }
            let recipient = abi_word(d, 5)?;
            Ok(EndpointEvent::Arrive {
                kind,
                contract: abi_address(&abi_word(d, 1)?)?.to_vec(),
                native_id: native_id(kind, abi_word(d, 2)?)?,
                amount,
                depositor: abi_address(&abi_word(d, 4)?)?.to_vec(),
                recipient: (recipient != [0u8; 32]).then_some(Address(recipient)),
            })
        } else if topic == keccak256(HOME_CALL_SIGNATURE.as_bytes()) {
            const MAX_EVM_HOME_CALL_BYTES: usize = 8 * 1024;
            let nonce = u64::try_from(abi_u128(&abi_word(d, 1)?)?)
                .map_err(|_| FamilyError::Malformed("nonce above u64"))?;
            let calls = abi_bytes(d, 2)?;
            if calls.len() > MAX_EVM_HOME_CALL_BYTES {
                return Err(FamilyError::Malformed("call list too long"));
            }
            Ok(EndpointEvent::Call {
                sender: abi_address(&abi_word(d, 0)?)?.to_vec(),
                nonce,
                calls,
            })
        } else if topic == keccak256(RELEASED_SIGNATURE.as_bytes()) {
            exact_words(d, 1)?;
            Ok(EndpointEvent::Released {
                departure: DepartureId(abi_word(d, 0)?),
            })
        } else if topic == keccak256(ESCAPED_SIGNATURE.as_bytes()) {
            exact_words(d, 4)?;
            let kind = kind_word(&abi_word(d, 0)?)?;
            Ok(EndpointEvent::Escaped {
                kind,
                contract: abi_address(&abi_word(d, 1)?)?.to_vec(),
                native_id: native_id(kind, abi_word(d, 2)?)?,
                to: abi_address(&abi_word(d, 3)?)?.to_vec(),
            })
        } else {
            Err(FamilyError::UnknownEvent)
        }
    }

    fn slice_read_rule(&self) -> SliceReadRule {
        SliceReadRule::AccountAndStorageProof
    }

    fn upgrade_authority_field(&self) -> &'static str {
        UPGRADE_AUTHORITY_FIELD
    }

    fn validate_address(&self, raw: &[u8]) -> Result<(), FamilyError> {
        expect_len(raw, 20)
    }

    fn home_key_scheme(&self) -> crate::object_layer::tx::HomeKeyScheme {
        crate::object_layer::tx::HomeKeyScheme::EthereumSecp256k1
    }

    fn display_address(&self, _ctx: &FamilyContext<'_>, raw: &[u8]) -> String {
        match <[u8; 20]>::try_from(raw) {
            Ok(a) => eip55(&a),
            Err(_) => format!("0x{}", hex::encode(raw)),
        }
    }

    fn validate_native_id(&self, kind: AssetKind, raw: &[u8]) -> Result<(), FamilyError> {
        match kind {
            AssetKind::Fungible => expect_len(raw, 0),
            AssetKind::Unique => expect_len(raw, 32),
        }
    }

    fn display_native_id(&self, raw: &[u8]) -> String {
        uint256_decimal(raw)
    }

    fn call_envelope(&self) -> &'static str {
        "ABI `bytes calls` of HomeCall(address,uint64,bytes); sender = msg.sender"
    }

    fn template_for(&self, kind: AssetKind) -> TemplateId {
        match kind {
            AssetKind::Fungible => TemplateId::FungibleV1,
            AssetKind::Unique => TemplateId::UniqueV1,
        }
    }

    fn canonical_build(&self) -> CanonicalBuild {
        CanonicalBuild {
            endpoint_path: ENDPOINT_PATH,
            endpoint_source_digest: source_digest(ENDPOINT_SOURCE),
            verifier_path: VERIFIER_PATH,
            verifier_source_digest: source_digest(VERIFIER_SOURCE),
            toolchain: "forge build (solc 0.8.26, optimizer 200 runs, bytecode_hash none)",
        }
    }

    fn dev_chain(&self) -> DevChain {
        DevChain {
            name: "anvil",
            chain_reference: "31337",
            address_prefix: "",
            launch: "anvil --chain-id 31337",
        }
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    //! ABI encoders matching `BudlumSettlementEndpoint.sol`, for the tests.
    use super::*;
    use crate::object_layer::family::{ArriveSpec, EventFixture};

    fn word_u(n: u128) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&n.to_be_bytes());
        w
    }

    fn word_addr(a: &[u8]) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(a);
        w
    }

    fn word_id(native_id: &[u8]) -> [u8; 32] {
        let mut w = [0u8; 32];
        if !native_id.is_empty() {
            w.copy_from_slice(native_id);
        }
        w
    }

    fn event(
        endpoint: &[u8],
        signature: &str,
        words: Vec<[u8; 32]>,
        tail: &[u8],
    ) -> RawEndpointEvent {
        let mut data: Vec<u8> = words.concat();
        data.extend_from_slice(tail);
        RawEndpointEvent {
            emitter: endpoint.to_vec(),
            topics: vec![keccak256(signature.as_bytes()).to_vec()],
            data,
            attributes: Vec::new(),
        }
    }

    pub struct EvmFixture;

    impl EventFixture for EvmFixture {
        fn address(&self, seed: u8) -> Vec<u8> {
            vec![seed; 20]
        }
        fn native_id(&self, seed: u8) -> Vec<u8> {
            word_u(u128::from(seed)).to_vec()
        }
        fn arrive(&self, endpoint: &[u8], spec: ArriveSpec<'_>) -> RawEndpointEvent {
            let ArriveSpec {
                kind,
                contract,
                native_id,
                amount,
                depositor,
                recipient,
            } = spec;
            let words = vec![
                word_u(u128::from(kind.code())),
                word_addr(contract),
                word_id(native_id),
                word_u(amount),
                word_addr(depositor),
                recipient.map_or([0u8; 32], |a| a.0),
            ];
            event(endpoint, ARRIVE_SIGNATURE, words, &[])
        }
        fn call(
            &self,
            endpoint: &[u8],
            sender: &[u8],
            nonce: u64,
            calls: &[u8],
        ) -> RawEndpointEvent {
            let words = vec![
                word_addr(sender),
                word_u(u128::from(nonce)),
                word_u(96),
                word_u(calls.len() as u128),
            ];
            let mut tail = calls.to_vec();
            tail.resize(calls.len().div_ceil(32) * 32, 0);
            event(endpoint, HOME_CALL_SIGNATURE, words, &tail)
        }
        fn released(&self, endpoint: &[u8], departure: &DepartureId) -> RawEndpointEvent {
            event(endpoint, RELEASED_SIGNATURE, vec![departure.0], &[])
        }
        fn escaped(
            &self,
            endpoint: &[u8],
            kind: AssetKind,
            contract: &[u8],
            native_id: &[u8],
            to: &[u8],
        ) -> RawEndpointEvent {
            let words = vec![
                word_u(u128::from(kind.code())),
                word_addr(contract),
                word_id(native_id),
                word_addr(to),
            ];
            event(endpoint, ESCAPED_SIGNATURE, words, &[])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evm_caip19_matches_the_reference_example_shape() {
        let ctx = FamilyContext {
            chain_reference: "11155111",
            address_prefix: "",
        };
        let mut id = [0u8; 32];
        id[31] = 7;
        let s = EvmFamily.caip19(&ctx, AssetKind::Unique, &[0xab; 20], &id);
        assert!(s.starts_with("eip155:11155111/erc721:0x"));
        assert!(s.ends_with("/7"));
    }

    #[test]
    fn uint256_decimal_handles_large_values() {
        assert_eq!(uint256_decimal(&[0u8; 32]), "0");
        assert_eq!(
            uint256_decimal(&[0xff; 32]),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
    }

    #[test]
    fn evm_refuses_a_fungible_event_with_a_token_id() {
        use crate::object_layer::family::{ArriveSpec, EventFixture};
        let ctx = FamilyContext {
            chain_reference: "31337",
            address_prefix: "",
        };
        let raw = fixture::EvmFixture.arrive(
            &[1; 20],
            ArriveSpec {
                kind: AssetKind::Fungible,
                contract: &[2; 20],
                native_id: &[9; 32],
                amount: 5,
                depositor: &[3; 20],
                recipient: None,
            },
        );
        assert!(EvmFamily.translate_event(&ctx, &raw).is_err());
    }

    #[test]
    fn evm_home_slice_proof_rejects_unproven_class_slice_fields() {
        use crate::cross_domain::evm::{account_proof, mpt, rlp};

        let addr20 = [0x42u8; 20];
        let admin_slot: [u8; 32] = [
            0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6,
            0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85,
            0x0b, 0x5d, 0x61, 0x03,
        ];
        let mut admin_val = [0u8; 32];
        admin_val[12..].copy_from_slice(&[0x11u8; 20]);

        // Build a single-leaf storage trie containing only the EIP-1967 admin slot.
        let storage_key = keccak256(&admin_slot);
        let rlp_val = rlp::encode(&rlp::Item::String(admin_val[12..].to_vec()));
        let storage_leaf = rlp::encode(&rlp::Item::List(vec![
            rlp::Item::String(mpt::hp_encode(&mpt::to_nibbles(&storage_key), true)),
            rlp::Item::String(rlp_val),
        ]));
        let storage_root = keccak256(&storage_leaf);
        let storage_proof = vec![storage_leaf];

        // Build a single-leaf state trie containing the contract account.
        let acct_rlp = rlp::encode(&rlp::Item::List(vec![
            rlp::Item::String(rlp::encode_uint_bytes(1)),
            rlp::Item::String(rlp::encode_uint_bytes(0)),
            rlp::Item::String(storage_root.to_vec()),
            rlp::Item::String(vec![0xABu8; 32]),
        ]));
        let acct_key = keccak256(&addr20);
        let state_leaf = rlp::encode(&rlp::Item::List(vec![
            rlp::Item::String(mpt::hp_encode(&mpt::to_nibbles(&acct_key), true)),
            rlp::Item::String(acct_rlp),
        ]));
        let state_root = keccak256(&state_leaf);
        let acct_proof = vec![state_leaf];
        assert!(account_proof::verify_account(&acct_proof, &state_root, &addr20).is_ok());

        let proof = HomeSliceProof {
            state_root,
            contract_account_proof: acct_proof,
            storage_proofs: vec![(admin_slot, admin_val, storage_proof)],
        };

        // Slice containing ONLY the proven admin slot passes.
        let mut honest_slice = ClassSlice::new();
        honest_slice.insert(UPGRADE_AUTHORITY_FIELD.to_string(), vec![0x11u8; 20]);
        assert_eq!(
            EvmFamily.verify_home_slice_proof("1", &addr20, &honest_slice, &proof),
            Ok(())
        );

        // Adding an unproven `paused` field alongside the valid admin slot MUST fail!
        let mut forged_slice = honest_slice.clone();
        forged_slice.insert("paused".to_string(), vec![1u8]);
        assert_eq!(
            EvmFamily.verify_home_slice_proof("1", &addr20, &forged_slice, &proof),
            Err(Refusal::UnprovenEvent)
        );

        // Shadowing `eip1967.admin` via its raw 0x-hex slot key MUST be refused so a
        // registrant cannot hide an active proxy admin from `upgrade_authority_field()`.
        let mut shadowed_admin = ClassSlice::new();
        shadowed_admin.insert(format!("0x{}", hex::encode(admin_slot)), admin_val.to_vec());
        assert_eq!(
            EvmFamily.verify_home_slice_proof("1", &addr20, &shadowed_admin, &proof),
            Err(Refusal::UnprovenEvent)
        );

        // Unreferenced or duplicate `storage_proofs` entries MUST be refused (strict bijection).
        assert_eq!(
            EvmFamily.verify_home_slice_proof("1", &addr20, &ClassSlice::new(), &proof),
            Err(Refusal::UnprovenEvent)
        );
        let mut bloated_proof = proof.clone();
        bloated_proof.storage_proofs.push((
            admin_slot,
            admin_val,
            proof.storage_proofs.first().unwrap().2.clone(),
        ));
        assert_eq!(
            EvmFamily.verify_home_slice_proof("1", &addr20, &honest_slice, &bloated_proof),
            Err(Refusal::UnprovenEvent)
        );
    }
}
