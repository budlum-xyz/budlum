//! Arweave `data_root` verification.
//!
//! A `.eth` name can point, through the ENS `contenthash` field, at an Arweave
//! transaction id. That id is the hash of the signature and NOT the hash of the
//! **content**; the field bound to the content is `data_root`: the data is split
//! into 256 KiB chunks, each chunk becomes a leaf, and the root of the tree is
//! committed in the transaction.
//!
//! This module rebuilds that tree. If the fetched bytes do not produce the
//! `data_root`, the page is not shown.
//!
//! # Why SHA-256 and an empty tail
//!
//! It is Arweave's choice and is not being re-chosen here. The chunk, leaf and
//! branch hashes are all SHA-256, the `note` field is a 32-byte **big-endian**
//! offset, and data that ends on a chunk boundary carries one more leaf over
//! zero bytes. Change any one of those and the root produced is not Arweave's
//! root. (SHA-384 is Arweave's signature-data hash, not its Merkle hash.) The
//! vectors in the tests come from arweave-js itself.
//!
//! # What is not verified
//!
//! The transaction signature, RSA-PSS, is not verified, because the question
//! this scanner asks is "do these bytes belong to this root", not "who signed
//! this transaction". The root comes from an ENS record, and verifying that
//! record is the ENS side's job. Conflating the two would put two separate
//! claims behind a single "verified" badge.

use sha2::{Digest, Sha256};

/// Arweave's maximum chunk size.
pub const MAX_CHUNK_SIZE: usize = 256 * 1024;
/// Arweave's minimum chunk size, used when rebalancing the last chunk.
pub const MIN_CHUNK_SIZE: usize = 32 * 1024;

/// The `note`: a 32-byte big-endian offset.
fn note_bytes(offset: usize) -> [u8; 32] {
    let mut note = [0u8; 32];
    let be = (offset as u128).to_be_bytes(); // 16 bytes
    note[16..].copy_from_slice(&be);
    note
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[derive(Debug, Clone, Copy)]
struct Node {
    id: [u8; 32],
    max_byte_range: usize,
}

/// Splits the bytes according to Arweave's chunking rule.
///
/// If the last chunk falls below `MIN_CHUNK_SIZE`, it is rebalanced together
/// with the one before it. That rule is arweave-js's own; skip it and the last
/// two chunks land on different boundaries, so the root does not hold. Data
/// whose length is a multiple of the chunk size (zero included) ends in an
/// empty chunk, which is not uploaded but is a leaf of the root.
fn split_chunks(data: &[u8]) -> Vec<(usize, usize)> {
    if data.len().is_multiple_of(MAX_CHUNK_SIZE) {
        let mut spans: Vec<(usize, usize)> = (0..data.len())
            .step_by(MAX_CHUNK_SIZE)
            .map(|start| (start, start + MAX_CHUNK_SIZE))
            .collect();
        spans.push((data.len(), data.len()));
        return spans;
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    while start < data.len() {
        let end = (start + MAX_CHUNK_SIZE).min(data.len());
        spans.push((start, end));
        start = end;
    }
    if spans.len() >= 2 {
        let last = spans[spans.len() - 1];
        if last.1 - last.0 < MIN_CHUNK_SIZE {
            let prev = spans[spans.len() - 2];
            let remaining_start = prev.0;
            let remaining_end = last.1;
            let total = remaining_end - remaining_start;
            let first_half = total.div_ceil(2);
            spans.truncate(spans.len() - 2);
            spans.push((remaining_start, remaining_start + first_half));
            spans.push((remaining_start + first_half, remaining_end));
        }
    }
    spans
}

fn build_layers(mut nodes: Vec<Node>) -> Node {
    while nodes.len() > 1 {
        let mut next: Vec<Node> = Vec::with_capacity(nodes.len().div_ceil(2));
        let mut i = 0;
        while i < nodes.len() {
            if i + 1 < nodes.len() {
                let left = nodes[i];
                let right = nodes[i + 1];
                let id = sha256(&[
                    &sha256(&[&left.id]),
                    &sha256(&[&right.id]),
                    &sha256(&[&note_bytes(left.max_byte_range)]),
                ]);
                next.push(Node {
                    id,
                    max_byte_range: right.max_byte_range,
                });
            } else {
                next.push(nodes[i]);
            }
            i += 2;
        }
        nodes = next;
    }
    nodes[0]
}

/// Computes the `data_root` of the bytes.
///
/// The root node's 32-byte `id`, as the transaction field carries it.
#[must_use]
pub fn data_root(data: &[u8]) -> [u8; 32] {
    let leaves: Vec<Node> = split_chunks(data)
        .into_iter()
        .map(|(start, end)| {
            let chunk = &data[start..end];
            let data_hash = sha256(&[chunk]);
            let id = sha256(&[&sha256(&[&data_hash]), &sha256(&[&note_bytes(end)])]);
            Node {
                id,
                max_byte_range: end,
            }
        })
        .collect();
    build_layers(leaves).id
}

/// The verdict that can be reached about an Arweave target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArweaveVerdict {
    Verified,
    RootMismatch { expected: String, produced: String },
}

/// Verifies the fetched bytes against the expected `data_root`.
#[must_use]
pub fn verify(expected_root: &[u8], data: &[u8]) -> ArweaveVerdict {
    let produced = data_root(data);
    // HIGH (CWE-354): a short expected root used to be accepted as a
    // prefix, so an attacker could brute-force content for a prefix of 1 to 31
    // bytes and raise a truncated root to the strength of full verification. A
    // truncated root is now refused: verification is granted only on exact
    // equality.
    let matches = expected_root.len() == produced.len() && expected_root == &produced[..];
    if matches {
        ArweaveVerdict::Verified
    } else {
        ArweaveVerdict::RootMismatch {
            expected: hex::encode(expected_root),
            produced: hex::encode(produced),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_chunk_root_is_the_leaf_id() {
        let data = b"budlum";
        let root = data_root(data);
        let data_hash = sha256(&[data.as_slice()]);
        let leaf = sha256(&[&sha256(&[&data_hash]), &sha256(&[&note_bytes(data.len())])]);
        assert_eq!(root, leaf);
    }

    #[test]
    fn the_root_changes_with_one_byte() {
        assert_ne!(data_root(b"budlum"), data_root(b"budlun"));
    }

    #[test]
    fn multi_chunk_data_builds_a_tree() {
        let data = vec![7u8; MAX_CHUNK_SIZE * 2 + MIN_CHUNK_SIZE];
        let root = data_root(&data);
        // It must differ from the two-chunk case, since the chunk count changed.
        let smaller = vec![7u8; MAX_CHUNK_SIZE * 2];
        assert_ne!(root, data_root(&smaller));
    }

    #[test]
    fn a_short_tail_is_rebalanced_not_left_tiny() {
        let data = vec![3u8; MAX_CHUNK_SIZE + 10];
        let spans = split_chunks(&data);
        assert_eq!(spans.len(), 2);
        for (start, end) in spans {
            assert!(end - start >= MIN_CHUNK_SIZE, "a tiny tail was left");
        }
    }

    #[test]
    fn verify_reports_both_roots_on_mismatch() {
        let data = b"budlum";
        match verify(&[0u8; 32], data) {
            ArweaveVerdict::RootMismatch { expected, produced } => {
                assert_ne!(expected, produced);
            }
            ArweaveVerdict::Verified => panic!("a zero root should not have verified"),
        }
        assert_eq!(verify(&data_root(data), data), ArweaveVerdict::Verified);
    }

    #[test]
    fn a_truncated_expected_root_is_rejected_not_verified() {
        // The HIGH (CWE-354) regression: a truncated root of 1 to 31 bytes
        // must not be raised to Verified merely for being a prefix of the correct
        // full-length root. The 16-byte prefix of the 32-byte full root is used
        // here, and it must be refused.
        let data = vec![9u8; MAX_CHUNK_SIZE + 1];
        let full_root = data_root(&data);
        assert_eq!(full_root.len(), 32, "a fixed precondition: a 32-byte root");
        let truncated = &full_root[..16];
        match verify(truncated, &data) {
            ArweaveVerdict::RootMismatch { .. } => {}
            ArweaveVerdict::Verified => {
                panic!("a truncated root should not have been raised to Verified (CWE-354)")
            }
        }
    }

    #[test]
    fn the_root_is_the_one_arweave_js_computes() {
        // `generateTransactionChunks` of arweave-js 1.15.7 over bytes `i % 251`:
        // one chunk, whole chunks (an empty last leaf), a rebalanced tail and an
        // odd number of leaves.
        for (len, root) in [
            (
                0usize,
                "c7d6d46ef2f289196c38ea8294d90a5742c0a2115df8f7d77dbfd7a18a2c7d02",
            ),
            (
                6,
                "6bc8cb50cabbc938ece46698a7fa67cf7afd3dd944fd9a28dea06927711ee2fe",
            ),
            (
                262_144,
                "82dcbb281d9b68b169ece1b1b95db005e5f7362a694b5b4d56530e66bc88ab9a",
            ),
            (
                262_154,
                "1b82ac72133f70a0f66c7385350ca9c6bf9df85d75f2cec194d4a0ac1444e9e9",
            ),
            (
                524_288,
                "1f66cd9af7edcc094841755809eb45b09f5fd2ea02e02d856df8af653452caa2",
            ),
            (
                557_056,
                "86a89635c4f6aa17a702cfdee09e014cd3d8821a70960136bb68f2d28606923e",
            ),
            (
                900_001,
                "455789f05995f1e37c0869a60b070ca951d6835fce94e30158bb89df3c9ecd93",
            ),
        ] {
            let data: Vec<u8> = (0..251u8).cycle().take(len).collect();
            assert_eq!(hex::encode(data_root(&data)), root, "{len} bytes");
        }
    }
}
