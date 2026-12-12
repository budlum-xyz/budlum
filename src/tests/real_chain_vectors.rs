//! Known-answer tests for the real-chain vectors under `tests/vectors/`:
//! the Fulu period-1915 light-client bootstrap, three Deneb execution
//! payload headers, and the Bitcoin block-170 payment branch. Each vector was
//! checked by an independent implementation (`tools/chain-vectors/`) before it
//! became a fixture here, so these tests pin production parsing to real
//! network bytes.

use crate::cross_domain::external::bitcoin_spv::{
    sha256d, verify_spv_raw_tx_inclusion, verify_spv_tx_inclusion,
};
use crate::cross_domain::external::ethereum_ssz::{
    execution_fields, execution_payload_root, sync_committee_root, BeaconHeader,
    LIGHT_CLIENT_HEADER_FIXED, SLOTS_PER_SYNC_COMMITTEE_PERIOD, SYNC_COMMITTEE_SSZ_LEN,
};
use sha2::{Digest, Sha256};

const FULU_BOOTSTRAP: &[u8] =
    include_bytes!("../../tests/vectors/ethereum/fulu-p1915-bootstrap.ssz");
const FULU_COMMITTEE: &[u8] =
    include_bytes!("../../tests/vectors/ethereum/fulu-p1915-committee.ssz");
const FULU_COMMITTEE_ROOT: &str =
    "e74fea87ad2fcc14a1f8fcc4b7364216a20aab11d3860690811b61eb35ffa659";
/// `current_sync_committee` generalized index in an Electra/Fulu `BeaconState`.
const CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA: u64 = 86;
const BOOTSTRAP_BRANCH_LEN: usize = 6;

const BITCOIN_170: &str = include_str!("../../tests/vectors/bitcoin/bitcoin-mainnet-170.json");

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s)
        .expect("fixture hex")
        .as_slice()
        .try_into()
        .expect("32 bytes")
}

fn sha_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn word(bytes: &[u8], at: usize) -> [u8; 32] {
    bytes[at..at + 32].try_into().expect("32-byte word")
}

/// Split a `LightClientBootstrap` (Electra/Fulu shape): a 4-byte header
/// offset, the fixed `current_sync_committee`, its branch, then the header.
fn split_bootstrap(wire: &[u8]) -> (&[u8], Vec<[u8; 32]>, &[u8]) {
    let offset = u32::from_le_bytes(wire[..4].try_into().expect("offset")) as usize;
    let committee_end = 4 + SYNC_COMMITTEE_SSZ_LEN;
    let branch_end = committee_end + 32 * BOOTSTRAP_BRANCH_LEN;
    assert_eq!(offset, branch_end, "header offset follows the fixed part");
    let branch = (0..BOOTSTRAP_BRANCH_LEN)
        .map(|i| word(wire, committee_end + 32 * i))
        .collect();
    (&wire[4..committee_end], branch, &wire[offset..])
}

fn beacon_header(header: &[u8]) -> BeaconHeader {
    assert!(header.len() >= LIGHT_CLIENT_HEADER_FIXED);
    BeaconHeader {
        slot: u64::from_le_bytes(header[0..8].try_into().expect("slot")),
        proposer_index: u64::from_le_bytes(header[8..16].try_into().expect("proposer")),
        parent_root: word(header, 16),
        state_root: word(header, 48),
        body_root: word(header, 80),
    }
}

fn open_branch(leaf: [u8; 32], branch: &[[u8; 32]], gindex: u64) -> [u8; 32] {
    let mut node = leaf;
    let mut index = gindex;
    for sibling in branch {
        node = if index & 1 == 1 {
            sha_pair(sibling, &node)
        } else {
            sha_pair(&node, sibling)
        };
        index >>= 1;
    }
    assert_eq!(
        index, 1,
        "branch length matches the generalized index depth"
    );
    node
}

#[test]
fn fulu_bootstrap_carries_the_period_1915_committee_under_its_state_root() {
    assert_eq!(FULU_BOOTSTRAP.len(), 25_652);
    let (committee, branch, header) = split_bootstrap(FULU_BOOTSTRAP);
    assert_eq!(committee, FULU_COMMITTEE);
    let root = sync_committee_root(committee).expect("committee root");
    assert_eq!(hex(&root), FULU_COMMITTEE_ROOT);

    let beacon = beacon_header(header);
    assert_eq!(beacon.slot, 15_692_704);
    assert_eq!(beacon.slot / SLOTS_PER_SYNC_COMMITTEE_PERIOD, 1915);
    assert_eq!(
        open_branch(root, &branch, CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA),
        beacon.state_root
    );
    assert_ne!(beacon.hash_tree_root(), [0u8; 32]);
}

#[test]
fn a_tampered_bootstrap_does_not_open_its_state_root() {
    let mut wire = FULU_BOOTSTRAP.to_vec();
    // Flip one byte of the first member key.
    wire[4] ^= 0x01;
    let (committee, branch, header) = split_bootstrap(&wire);
    let root = sync_committee_root(committee).expect("still well-formed");
    assert_ne!(hex(&root), FULU_COMMITTEE_ROOT);
    let beacon = beacon_header(header);
    assert_ne!(
        open_branch(root, &branch, CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA),
        beacon.state_root
    );
}

struct ExecutionCase {
    wire: &'static [u8],
    root: &'static str,
    state_root: &'static str,
    receipts_root: &'static str,
    block_hash: &'static str,
    transactions_root: &'static str,
}

const DENEB_EXECUTION: [ExecutionCase; 3] = [
    ExecutionCase {
        wire: include_bytes!("../../tests/vectors/ethereum/deneb-execution/case_0.ssz"),
        root: "18de925788ca2214a51fafbaf9f23634949d20a07bf282852f919351fe353b06",
        state_root: "ba99c456c56ed0c49a3b0955417dbd649c53a18f3f77e152640afb33b798a53b",
        receipts_root: "120b7f6ffe64b862b64600459a8742201dc5d33cc561994e5d5ac667b0eb9df6",
        block_hash: "99d1b4611c738b6900735ae476af175e3b758e1d02a39bd769d9bb787e4f126d",
        transactions_root: "369313fdd0d3ad43bec28796be4076a9e551ef9e57d08e25e27da51a86ffdfa0",
    },
    ExecutionCase {
        wire: include_bytes!("../../tests/vectors/ethereum/deneb-execution/case_1.ssz"),
        root: "d9c6cae72cf2bc10b9472d2d987fe74947c00e05027eb510ef05e7438d89c7f4",
        state_root: "fbcbc7d3bfde5488e22560d1caad7f7454aeec3b25df335948f7cc62265e136f",
        receipts_root: "655df7d38788f68f8eb643d493d4e34cf340e4e806b9de9813ac3cffdb4c661d",
        block_hash: "b386bf7d7fdda70379ad82151292a2e7780807f83fee7ae437214469bf9b371f",
        transactions_root: "6ca88d1e5e6ba58fbba668476220d4577c90293e809929e270265cb0a73b393b",
    },
    ExecutionCase {
        wire: include_bytes!("../../tests/vectors/ethereum/deneb-execution/case_2.ssz"),
        root: "380e5ffd0c428295a9616c65827a5ff0d2ffcca9b09913e2a75680c88a938b64",
        state_root: "14fea0bfaae4e4bca1403fe004b74c27e25b6413a88cc9930f4af2c41d3557a4",
        receipts_root: "4d8e7e029bb438002569e6ba6e799bfe42c4ceb2ed2d85ba583b8717829951e2",
        block_hash: "b497358d8f32f6203a44f7ab5626bc67c57af8c9f0ee87b9e7282ee805563a7d",
        transactions_root: "68b73304ee90bf096eec92e8a3fc7c179eca294b83816df2ee541eee7299f743",
    },
];

#[test]
fn deneb_execution_headers_hash_to_their_reference_roots() {
    for (i, case) in DENEB_EXECUTION.iter().enumerate() {
        let root = execution_payload_root(case.wire).expect("canonical header");
        assert_eq!(hex(&root), case.root, "case {i} root");
        let fields = execution_fields(case.wire).expect("fields");
        assert_eq!(hex(&fields.state_root), case.state_root, "case {i}");
        assert_eq!(hex(&fields.receipts_root), case.receipts_root, "case {i}");
        assert_eq!(hex(&fields.block_hash), case.block_hash, "case {i}");
        assert_eq!(
            hex(&fields.transactions_root),
            case.transactions_root,
            "case {i}"
        );
    }
}

#[test]
fn a_noncanonical_execution_header_is_not_a_commitment() {
    let wire = DENEB_EXECUTION[0].wire;
    assert!(execution_payload_root(&wire[..583]).is_err());
    let mut bad_offset = wire.to_vec();
    bad_offset[436..440].copy_from_slice(&585u32.to_le_bytes());
    assert!(execution_payload_root(&bad_offset).is_err());
    let mut oversized = wire[..584].to_vec();
    oversized.resize(584 + 33, 0);
    assert!(execution_payload_root(&oversized).is_err());
}

struct BitcoinVector {
    header: Vec<u8>,
    block_id: [u8; 32],
    txid: [u8; 32],
    stripped_tx: Vec<u8>,
    index: u32,
    branch: Vec<[u8; 32]>,
}

/// Display-order hex (as explorers print it) to internal byte order.
fn internal(display: &str) -> [u8; 32] {
    let mut bytes = hex32(display);
    bytes.reverse();
    bytes
}

fn bitcoin_170() -> BitcoinVector {
    let v: serde_json::Value = serde_json::from_str(BITCOIN_170).expect("fixture json");
    let s = |k: &str| v[k].as_str().expect("string field").to_string();
    BitcoinVector {
        header: hex::decode(s("header")).expect("header hex"),
        block_id: internal(&s("block_id")),
        txid: internal(&s("txid")),
        stripped_tx: hex::decode(s("stripped_tx")).expect("tx hex"),
        index: u32::try_from(v["index"].as_u64().expect("index")).expect("u32"),
        branch: v["branch"]
            .as_array()
            .expect("branch")
            .iter()
            .map(|b| internal(b.as_str().expect("branch hex")))
            .collect(),
    }
}

#[test]
fn bitcoin_block_170_pays_through_its_merkle_root() {
    let v = bitcoin_170();
    assert_eq!(v.header.len(), 80);
    assert_eq!(sha256d(&v.header), v.block_id);
    let merkle_root = word(&v.header, 36);
    assert!(verify_spv_tx_inclusion(
        &v.txid,
        &merkle_root,
        v.index,
        &v.branch
    ));
    let verified =
        verify_spv_raw_tx_inclusion(&v.stripped_tx, &merkle_root, v.index, &v.branch, false)
            .expect("raw inclusion");
    assert_eq!(verified.txid, v.txid);
    assert!(!verified.is_coinbase);
}

#[test]
fn bitcoin_block_170_refuses_a_wrong_index_or_a_tampered_tx() {
    let v = bitcoin_170();
    let merkle_root = word(&v.header, 36);
    assert!(!verify_spv_tx_inclusion(
        &v.txid,
        &merkle_root,
        0,
        &v.branch
    ));
    let mut tx = v.stripped_tx.clone();
    let last = tx.len() - 1;
    tx[last] ^= 0x01;
    assert!(verify_spv_raw_tx_inclusion(&tx, &merkle_root, v.index, &v.branch, false).is_err());
}
