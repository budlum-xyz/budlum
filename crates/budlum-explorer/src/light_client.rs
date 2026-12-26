//! Light client: knowing which state root is valid.
//!
//! A browser asks a node, and the node can lie. Three separate questions have
//! three separate answers, and this module is about the third.
//!
//! * **Content bytes** cannot lie: if the hash does not match, the bytes are
//!   thrown away ([`crate::fetch`]).
//! * **BNS resolution** can lie: a node that returns the attacker's content ID
//!   shows a page that is *verified and wrong*. Resolution has to be bound to a
//!   state proof ([`crate::bns_proof`]).
//! * **Chain headers**: knowing which state root is valid means following a
//!   header chain. That is this module.
//!
//! WIRING: Consumed by browser/extension light-client callers verifying
//! checkpointed multi-RPC quorum headers (`PinnedCheckpoint`, `select_quorum_header`).
//!
//! # Measured: following every header is expensive
//!
//! Adding up the `BlockHeader` fields in `src/core/block.rs` gives roughly 603
//! bytes per header. The hash fields are `String` written with `hex::encode`,
//! so every thirty-two byte root occupies sixty-four characters.
//!
//! | following           | 1s blocks | 6s blocks  | 12s blocks |
//! |---------------------|-----------|------------|------------|
//! | every header        | 1.5 GB/mo | 248 MB/mo  | 124 MB/mo  |
//! | epoch boundaries    | 149 MB/mo | 24.8 MB/mo | 12.4 MB/mo |
//!
//! Hence the decision: **the browser does not follow every header, only
//! finalized epoch boundaries.** The length of an epoch belongs to the network
//! ([`epoch_length_for_chain_id`]): the table above is for epochs of ten
//! blocks, and mainnet's hundred make it ten times smaller. Verifying a state
//! proof needs exactly one thing, that the root the proof binds to sits in a
//! finalized header; the headers in between answer nothing about that.
//!
//! # What is not verified, stated plainly
//!
//! This module does not prove on its own that a header is **final**. Budlum
//! carries multiple consensus kinds and finality is produced seven different
//! ways behind `DomainFinalityAdapter` (`PoW` header-chain, `PoS`, `PoA`, BFT,
//! ZK, storage attestation, AI inference). A browser verifying all seven is a
//! separate piece of work and it **has not been done**. Until it is, header
//! following asks a `FinalitySource`, and when that source is merely asserting
//! something the result is labelled
//! [`crate::evidence::Strength::RpcClaimOnly`].
//!
//! Presenting this as "there is a light client" would be selling a guarantee
//! that does not exist.

use crate::evidence::{Claim, Evidence, Strength};
use sha2::{Digest, Sha256};

/// How many blocks an epoch of the network `chain_id` has, or `None` for a
/// network this client does not know.
///
/// Must match `Network::consensus_params` in `src/core/chain_config.rs`; the
/// `explorer-parity` gate compares the two. A client that counts epochs with
/// another network's length refuses every honest header.
#[must_use]
pub const fn epoch_length_for_chain_id(chain_id: u64) -> Option<u64> {
    match chain_id {
        45260 => Some(100),
        45261 => Some(50),
        45262 => Some(10),
        _ => None,
    }
}

/// [`epoch_length_for_chain_id`], with the refusal spelled out.
fn known_epoch_length(chain_id: u64) -> Result<u64, String> {
    epoch_length_for_chain_id(chain_id)
        .ok_or_else(|| format!("chain id {chain_id} is not a Budlum network this client knows"))
}

/// A followed header.
///
/// `state_root` and `hash` are hex `String`s on the chain, and are kept that
/// way here, because the comparison has to be made in the form the chain
/// writes. Converting to raw bytes would take a header from 603 to 443 bytes,
/// a 26 percent saving, but that is a consensus surface change and is not made
/// here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedHeader {
    pub index: u64,
    pub epoch: u64,
    pub state_root: String,
    pub hash: String,
}

impl TrackedHeader {
    /// Is this header an epoch boundary of a network whose epochs have
    /// `epoch_length` blocks?
    #[must_use]
    pub const fn is_epoch_boundary(&self, epoch_length: u64) -> bool {
        epoch_length != 0 && self.index.is_multiple_of(epoch_length)
    }
}

/// Who speaks about finality.
pub trait FinalitySource {
    /// Is this header final, and **how** do we know?
    ///
    /// The returned `Claim` is the source declaring its own strength. A source
    /// that wants to say `Verified` must have verified a proof; "the RPC said
    /// so" is `RpcClaimOnly`.
    fn finality_of(&self, header: &TrackedHeader) -> Claim;
}

/// A store of finalized epoch boundaries.
///
/// Only epoch boundaries are kept, and the store is bounded: a browser cannot
/// hold an unbounded chain. At the limit the **oldest** header is dropped,
/// because a state proof always binds to a recent root.
#[derive(Debug, Clone)]
pub struct HeaderStore {
    headers: Vec<TrackedHeader>,
    capacity: usize,
    epoch_length: u64,
}

impl HeaderStore {
    /// Default capacity: 1024 epoch boundaries.
    ///
    /// A mainnet epoch is a hundred blocks of six seconds, so 1024 epochs are
    /// about seven days. The root a proof binds to is expected to fall inside
    /// that window; if it does not, the proof is stale and belongs rejected.
    pub const DEFAULT_CAPACITY: usize = 1024;

    /// An empty store that follows the network `chain_id`.
    ///
    /// # Errors
    ///
    /// A network this client does not know.
    pub fn new(chain_id: u64) -> Result<Self, String> {
        Self::with_capacity(chain_id, Self::DEFAULT_CAPACITY)
    }

    /// As [`Self::new`], with room for `capacity` epoch boundaries.
    ///
    /// # Errors
    ///
    /// A network this client does not know.
    pub fn with_capacity(chain_id: u64, capacity: usize) -> Result<Self, String> {
        Ok(Self {
            headers: Vec::new(),
            capacity: capacity.max(1),
            epoch_length: known_epoch_length(chain_id)?,
        })
    }

    /// Accepts a header.
    ///
    /// # Errors
    ///
    /// A header that is not an epoch boundary, an index that moves backwards,
    /// or a different hash at an index already held. The last is a sign of a
    /// fork, and is never quietly overwritten.
    pub fn accept(&mut self, header: TrackedHeader) -> Result<(), String> {
        let zero64 = "0".repeat(64);
        if header.hash.trim().is_empty()
            || header.state_root.trim().is_empty()
            || header.state_root == zero64
            || header.hash == zero64
        {
            return Err(String::from(
                "header hash and state_root must both be non-empty and non-zero",
            ));
        }
        let epoch_length = self.epoch_length;
        if !header.is_epoch_boundary(epoch_length) {
            return Err(format!(
                "header {} is not an epoch boundary (epochs of {epoch_length} blocks); \
                 the browser does not follow the headers in between",
                header.index
            ));
        }
        if header.epoch != header.index / epoch_length {
            return Err(format!(
                "header {} claims epoch {} but its index puts it in epoch {}",
                header.index,
                header.epoch,
                header.index / epoch_length
            ));
        }
        if let Some(last) = self.headers.last() {
            if header.index == last.index {
                if header.hash != last.hash || header.state_root != last.state_root {
                    return Err(format!(
                        "two different hashes appeared for index {} ({} and {}); \
                         that is a sign of a fork and is not resolved silently",
                        header.index, last.hash, header.hash
                    ));
                }
                return Ok(());
            }
            if header.index < last.index {
                return Err(format!(
                    "header {} is behind {}, which was already seen; a chain that \
                     moves backwards is not accepted",
                    header.index, last.index
                ));
            }
        }
        self.headers.push(header);
        if self.headers.len() > self.capacity {
            self.headers.remove(0);
        }
        Ok(())
    }

    /// The most recent finalized root.
    #[must_use]
    pub fn tip(&self) -> Option<&TrackedHeader> {
        self.headers.last()
    }

    /// Is this state root in a followed header?
    #[must_use]
    pub fn knows_state_root(&self, state_root: &str) -> bool {
        self.headers.iter().any(|h| h.state_root == state_root)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// How strongly a state root can be trusted.
    ///
    /// All three are required: the root must sit in a known header, that header
    /// must be final, and the result cannot be stronger than the strength of
    /// whatever source asserted that finality.
    pub fn strength_of<S: FinalitySource>(&self, source: &S, state_root: &str) -> Evidence {
        let Some(header) = self.headers.iter().rfind(|h| h.state_root == state_root) else {
            return Evidence::new().with(Claim::new(
                "light-client",
                Strength::Refused,
                "the state root is in no followed finalized header",
            ));
        };
        Evidence::new().with(source.finality_of(header))
    }
}

// ---------------------------------------------------------------------------
// Sparse Merkle trie proof: a 256-level keyed trie over account state.
// ---------------------------------------------------------------------------

const TRIE_DEPTH: usize = 256;
const DOMAIN_PREFIX: &[u8] = b"BDLM_MERKLE_TRIE_V1";

/// A state proof for one address.
///
/// The node never produced this shape: account proofs come from the
/// consensus accounts tree, so this verifier does not run against the live
/// chain. It is kept so the browser side has the rule written down once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub address: [u8; 32],
    pub siblings: Vec<[u8; 32]>,
    pub directions: Vec<bool>,
    pub leaf_hash: [u8; 32],
}

fn get_bit(bytes: &[u8; 32], index: usize) -> bool {
    let byte = bytes[index / 8];
    let bit = 7 - (index % 8);
    (byte >> bit) & 1 == 1
}

fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Two empty children collapse to empty: zero, not `H(0||0)`.
fn combine_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    if *left == [0u8; 32] && *right == [0u8; 32] {
        return [0u8; 32];
    }
    hash_internal(left, right)
}

fn finalize_root(raw: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_PREFIX);
    h.update(raw);
    h.finalize().into()
}

/// A leaf hash: `SHA-256(0x01 || address || balance_le || nonce_le)`.
#[must_use]
pub fn hash_leaf(address: &[u8; 32], balance: u64, nonce: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(address);
    h.update(balance.to_le_bytes());
    h.update(nonce.to_le_bytes());
    h.finalize().into()
}

impl MerkleProof {
    /// Does this proof bind to that root?
    ///
    /// The direction bits are **derived from the address and compared**.
    /// Without the comparison a valid proof could be labelled as a proof for a
    /// different address. Trie root binding invariant: address direction bits
    /// must match the target address strictly.
    #[must_use]
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if self.leaf_hash == [0u8; 32] || *expected_root == [0u8; 32] {
            return false;
        }
        if self.siblings.len() != TRIE_DEPTH || self.directions.len() != TRIE_DEPTH {
            return false;
        }
        let mut current = self.leaf_hash;
        for i in 0..TRIE_DEPTH {
            let expected_direction = get_bit(&self.address, TRIE_DEPTH - 1 - i);
            if self.directions[i] != expected_direction {
                return false;
            }
            let (left, right) = if self.directions[i] {
                (self.siblings[i], current)
            } else {
                (current, self.siblings[i])
            };
            current = combine_nodes(&left, &right);
        }
        &finalize_root(&current) == expected_root
    }
}

// ---------------------------------------------------------------------------
// Multi-RPC 2-of-3 quorum & pinned checkpoint header acceptance
// ---------------------------------------------------------------------------

/// A pinned checkpoint header anchor that mobile/browser light clients refuse
/// to contradict regardless of what an untrusted RPC reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedCheckpoint {
    /// Pinned header index/height.
    pub index: u64,
    /// Pinned header hash.
    pub hash: String,
    /// Pinned state root hash.
    pub state_root: String,
}

/// Verified multi-RPC header selection policy (default: at least 2 matching RPCs).
///
/// Prevents a single compromised or Eclipse-isolated RPC from feeding false
/// headers or state roots to a mobile/browser light client.
///
/// # Errors
///
/// Returns an error string when `chain_id` is not a known network, when fewer
/// than `min_quorum` responses exist, when RPC nodes fail to reach quorum agreement, or when the quorum winner disagrees
/// with `pinned_checkpoint`.
pub fn select_quorum_header(
    chain_id: u64,
    responses: &[TrackedHeader],
    min_quorum: usize,
    pinned_checkpoint: Option<&PinnedCheckpoint>,
) -> Result<TrackedHeader, String> {
    let epoch_length = known_epoch_length(chain_id)?;
    if min_quorum == 0 {
        return Err("min_quorum must be at least 1".to_string());
    }
    if responses.len() < min_quorum {
        return Err(format!(
            "only {} RPC responses provided; quorum requires {}",
            responses.len(),
            min_quorum
        ));
    }

    let mut counts: std::collections::BTreeMap<(u64, u64, &str, &str), (usize, &TrackedHeader)> =
        std::collections::BTreeMap::new();
    for hdr in responses {
        let key = (
            hdr.index,
            hdr.epoch,
            hdr.state_root.as_str(),
            hdr.hash.as_str(),
        );
        counts
            .entry(key)
            .and_modify(|(n, _)| *n += 1)
            .or_insert((1, hdr));
    }

    let qualified: Vec<(usize, &TrackedHeader)> = counts
        .into_values()
        .filter(|(n, hdr)| {
            *n >= min_quorum
                && !hdr.state_root.trim().is_empty()
                && !hdr.hash.trim().is_empty()
                && hdr.is_epoch_boundary(epoch_length)
                && hdr.epoch == hdr.index / epoch_length
        })
        .collect();
    let top_votes = qualified.iter().map(|(n, _)| *n).max().ok_or_else(|| {
        format!(
            "RPC quorum disagreement: no valid header reached {min_quorum}-of-{} agreement",
            responses.len()
        )
    })?;
    let mut tied_top = qualified.into_iter().filter(|(n, _)| *n == top_votes);
    let (_, first_winner) = tied_top
        .next()
        .ok_or_else(|| "RPC quorum winner missing".to_string())?;
    if tied_top.next().is_some() {
        return Err(format!(
            "RPC split-brain quorum tie at {top_votes} votes; refusing ambiguous header"
        ));
    }
    let winner = first_winner.clone();

    if let Some(pin) = pinned_checkpoint {
        if winner.index == pin.index
            && (winner.hash != pin.hash || winner.state_root != pin.state_root)
        {
            return Err(format!(
                "quorum header at checkpoint {} disagrees with pinned checkpoint hash/root",
                pin.index
            ));
        }
        if winner.index < pin.index {
            return Err(format!(
                "quorum header index {} regresses below pinned checkpoint {}",
                winner.index, pin.index
            ));
        }
    }

    Ok(winner)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: u64 = 45260;
    const TESTNET: u64 = 45261;
    const DEVNET: u64 = 45262;

    struct HonestChain;
    impl FinalitySource for HonestChain {
        fn finality_of(&self, header: &TrackedHeader) -> Claim {
            Claim::new(
                "finality",
                Strength::RpcClaimOnly,
                &format!(
                    "finality for epoch {} is an RPC assertion; the seven \
                     DomainFinalityAdapter forms are not verified in the browser",
                    header.epoch
                ),
            )
        }
    }

    fn header(index: u64) -> TrackedHeader {
        TrackedHeader {
            index,
            epoch: index / 10,
            state_root: format!("root{index}"),
            hash: format!("hash{index}"),
        }
    }

    #[test]
    fn each_network_is_followed_with_its_own_epoch_length() {
        for (chain_id, epoch_length) in [(MAINNET, 100), (TESTNET, 50), (DEVNET, 10)] {
            let boundary = TrackedHeader {
                epoch: 3,
                ..header(3 * epoch_length)
            };
            let mut store = HeaderStore::new(chain_id).unwrap();
            store.accept(boundary.clone()).unwrap();
            let picked =
                select_quorum_header(chain_id, &[boundary.clone(), boundary.clone()], 2, None);
            assert_eq!(picked, Ok(boundary));

            // Counted with another network's length, the same height is
            // inside an epoch or in another one.
            let between = TrackedHeader {
                epoch: 3,
                ..header(3 * epoch_length + 5)
            };
            assert!(store.accept(between.clone()).is_err());
            assert!(select_quorum_header(chain_id, &[between.clone(), between], 2, None).is_err());
            let miscounted = TrackedHeader {
                epoch: 5,
                ..header(4 * epoch_length)
            };
            assert!(store.accept(miscounted.clone()).is_err());
            assert!(
                select_quorum_header(chain_id, &[miscounted.clone(), miscounted], 2, None).is_err()
            );
        }
    }

    #[test]
    fn an_unknown_network_is_refused_not_guessed() {
        assert!(HeaderStore::new(1).is_err());
        assert!(select_quorum_header(1, &[header(10), header(10)], 2, None).is_err());
    }

    #[test]
    fn a_wrong_epoch_or_a_changed_state_root_is_refused() {
        let mut store = HeaderStore::new(DEVNET).unwrap();
        assert!(store.accept(header(10)).is_ok());
        let mut forked = header(10);
        forked.state_root = "other".to_string();
        assert!(store.accept(forked).is_err());
        let mut wrong_epoch = header(20);
        wrong_epoch.epoch = 7;
        assert!(store.accept(wrong_epoch).is_err());
    }

    #[test]
    fn only_epoch_boundaries_are_accepted() {
        let mut store = HeaderStore::new(DEVNET).unwrap();
        assert!(store.accept(header(10)).is_ok());
        let err = store.accept(header(13)).unwrap_err();
        assert!(err.contains("is not an epoch boundary"), "{err}");
    }

    #[test]
    fn a_second_hash_at_one_index_is_a_fork_not_an_update() {
        let mut store = HeaderStore::new(DEVNET).unwrap();
        store.accept(header(10)).unwrap();
        let mut twin = header(10);
        twin.hash = String::from("different");
        let err = store.accept(twin).unwrap_err();
        assert!(err.contains("a sign of a fork"), "{err}");
    }

    #[test]
    fn a_header_with_an_empty_hash_or_state_root_is_refused() {
        let mut store = HeaderStore::new(DEVNET).unwrap();
        let mut no_hash = header(10);
        no_hash.hash.clear();
        assert!(store.accept(no_hash).is_err());
        let mut no_root = header(10);
        no_root.state_root.clear();
        assert!(store.accept(no_root).is_err());
        assert!(store.accept(header(10)).is_ok(), "nothing was held");
    }

    #[test]
    fn the_chain_does_not_go_backwards() {
        let mut store = HeaderStore::new(DEVNET).unwrap();
        store.accept(header(20)).unwrap();
        assert!(store.accept(header(10)).is_err());
    }

    #[test]
    fn capacity_drops_the_oldest_not_the_newest() {
        let mut store = HeaderStore::with_capacity(DEVNET, 2).unwrap();
        store.accept(header(10)).unwrap();
        store.accept(header(20)).unwrap();
        store.accept(header(30)).unwrap();
        assert_eq!(store.len(), 2);
        assert!(!store.knows_state_root("root10"));
        assert!(store.knows_state_root("root30"));
        assert_eq!(store.tip().unwrap().index, 30);
    }

    #[test]
    fn an_unknown_state_root_is_refused_not_assumed() {
        let store = HeaderStore::new(DEVNET).unwrap();
        let e = store.strength_of(&HonestChain, "root10");
        assert_eq!(e.weakest(), Strength::Refused);
    }

    #[test]
    fn a_known_root_is_only_as_strong_as_the_finality_source() {
        let mut store = HeaderStore::new(DEVNET).unwrap();
        store.accept(header(10)).unwrap();
        let e = store.strength_of(&HonestChain, "root10");
        assert_eq!(e.weakest(), Strength::RpcClaimOnly);
        assert!(e.badge().contains("DomainFinalityAdapter"));
    }

    #[test]
    fn a_merkle_proof_verifies_only_against_its_own_root() {
        // A single-leaf trie: every sibling is empty.
        let address = [0xAAu8; 32];
        let leaf = hash_leaf(&address, 100, 3);
        let mut current = leaf;
        let mut directions = Vec::with_capacity(TRIE_DEPTH);
        for i in 0..TRIE_DEPTH {
            let bit = get_bit(&address, TRIE_DEPTH - 1 - i);
            directions.push(bit);
            let (l, r) = if bit {
                ([0u8; 32], current)
            } else {
                (current, [0u8; 32])
            };
            current = combine_nodes(&l, &r);
        }
        let root = finalize_root(&current);
        let proof = MerkleProof {
            address,
            siblings: vec![[0u8; 32]; TRIE_DEPTH],
            directions,
            leaf_hash: leaf,
        };
        assert!(proof.verify(&root));
        assert!(!proof.verify(&[0u8; 32]));
    }

    #[test]
    fn a_proof_relabelled_to_another_address_does_not_verify() {
        let address = [0xAAu8; 32];
        let leaf = hash_leaf(&address, 100, 3);
        let mut current = leaf;
        let mut directions = Vec::with_capacity(TRIE_DEPTH);
        for i in 0..TRIE_DEPTH {
            let bit = get_bit(&address, TRIE_DEPTH - 1 - i);
            directions.push(bit);
            let (l, r) = if bit {
                ([0u8; 32], current)
            } else {
                (current, [0u8; 32])
            };
            current = combine_nodes(&l, &r);
        }
        let root = finalize_root(&current);
        let forged = MerkleProof {
            address: [0xBBu8; 32],
            siblings: vec![[0u8; 32]; TRIE_DEPTH],
            directions,
            leaf_hash: leaf,
        };
        assert!(
            !forged.verify(&root),
            "a proof with a relabelled address must not pass"
        );
    }

    #[test]
    fn a_short_proof_is_refused() {
        let proof = MerkleProof {
            address: [1u8; 32],
            siblings: vec![[0u8; 32]; 4],
            directions: vec![false; 4],
            leaf_hash: [2u8; 32],
        };
        assert!(!proof.verify(&[0u8; 32]));
    }

    #[test]
    fn multi_rpc_two_of_three_quorum_rejects_lying_rpc_and_pin_mismatch() {
        let honest_a = header(20);
        let honest_b = header(20);
        let lying_c = TrackedHeader {
            index: 20,
            epoch: 2,
            state_root: "evil_root".to_string(),
            hash: "evil_hash".to_string(),
        };
        let pin = PinnedCheckpoint {
            index: 20,
            hash: "hash20".to_string(),
            state_root: "root20".to_string(),
        };
        let picked = select_quorum_header(
            DEVNET,
            &[honest_a.clone(), lying_c.clone(), honest_b],
            2,
            Some(&pin),
        )
        .expect("2-of-3 quorum wins over single lying RPC");
        assert_eq!(picked.state_root, "root20");

        let split = [
            honest_a.clone(),
            lying_c.clone(),
            TrackedHeader {
                index: 20,
                epoch: 2,
                state_root: "third_root".to_string(),
                hash: "third_hash".to_string(),
            },
        ];
        assert!(select_quorum_header(DEVNET, &split, 2, Some(&pin)).is_err());

        let bad_pin = PinnedCheckpoint {
            index: 20,
            hash: "pinned_different_hash".to_string(),
            state_root: "root20".to_string(),
        };
        assert!(
            select_quorum_header(DEVNET, &[honest_a.clone(), honest_a], 2, Some(&bad_pin)).is_err()
        );

        // Split-brain tie (2 honest vs 2 Sybil at min_quorum = 2) and empty/zero roots must be refused.
        let fork_a = header(30);
        let fork_b = TrackedHeader {
            index: 30,
            epoch: 3,
            state_root: "sybil_root".to_string(),
            hash: "sybil_hash".to_string(),
        };
        assert!(
            select_quorum_header(
                DEVNET,
                &[fork_a.clone(), fork_a, fork_b.clone(), fork_b],
                2,
                None
            )
            .is_err(),
            "2-vs-2 split-brain quorum tie must be refused"
        );
        let mut store = HeaderStore::new(DEVNET).unwrap();
        assert!(
            store
                .accept(TrackedHeader {
                    index: 10,
                    epoch: 1,
                    state_root: String::new(),
                    hash: "hash10".to_string(),
                })
                .is_err(),
            "empty state_root must be refused by HeaderStore"
        );
    }

    #[test]
    fn empty_leaf_sentinel_is_refused_as_positive_account_inclusion_proof() {
        let empty_root = finalize_root(&[0u8; 32]);
        let target = [0x42u8; 32];
        let mut directions = Vec::with_capacity(TRIE_DEPTH);
        for i in 0..TRIE_DEPTH {
            directions.push(get_bit(&target, TRIE_DEPTH - 1 - i));
        }
        let absent = MerkleProof {
            address: target,
            siblings: vec![[0u8; 32]; TRIE_DEPTH],
            directions,
            leaf_hash: [0u8; 32],
        };
        assert!(
            !absent.verify(&empty_root),
            "empty subtree sentinel [0; 32] indicates absence, never positive inclusion"
        );
    }

    #[test]
    fn header_store_refuses_blank_fields_and_evaluates_newest_matching_epoch() {
        struct EpochThresholdFinality;
        impl FinalitySource for EpochThresholdFinality {
            fn finality_of(&self, header: &TrackedHeader) -> Claim {
                if header.epoch >= 2 {
                    Claim::new("finality", Strength::Verified, "epoch >= 2 finalized")
                } else {
                    Claim::new("finality", Strength::RpcClaimOnly, "older epoch")
                }
            }
        }

        let mut store = HeaderStore::new(DEVNET).unwrap();
        let mut blank_root = header(10);
        blank_root.state_root = "   ".to_string();
        assert!(store.accept(blank_root).is_err());

        let mut blank_hash = header(10);
        blank_hash.hash = String::new();
        assert!(store.accept(blank_hash).is_err());

        let mut h10 = header(10);
        h10.state_root = "idle_root".to_string();
        let mut h20 = header(20);
        h20.state_root = "idle_root".to_string();
        store.accept(h10).unwrap();
        store.accept(h20).unwrap();

        let ev = store.strength_of(&EpochThresholdFinality, "idle_root");
        assert_eq!(
            ev.weakest(),
            Strength::Verified,
            "strength_of must evaluate the newest followed epoch carrying state_root"
        );
    }
}
