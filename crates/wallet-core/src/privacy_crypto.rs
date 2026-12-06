//! Field-native Poseidon helpers matching in-repo `budzero/bud-vm`.
//!
//! The permutation is not written here. It is the Poseidon parameter set
//! (Goldilocks, width 12, 8 full and 22 partial rounds, capacity 4), defined once in
//! `budlum-note-packing` and read by `budzero/bud-vm`, by the `budzero/bud-proof` AIR
//! and by this wallet. A wallet that computed a commitment with a different function
//! than the VM proves would produce notes and nullifiers no proof can open, so there is
//! no copy to drift: `budzero/bud-proof/tests/poseidon_parity.rs` checks the shared
//! definition against Plonky3's own permutation, and the tests below pin this file to
//! the shared definition.
//!
//! A note commitment and a nullifier are long-lived: the chain keeps them for as
//! long as the note exists. One 64-bit lane gives about 32 bits of collision
//! resistance, which is not a commitment, so both are four lanes of the
//! permutation output (about 256 bits). Lane 0 of each is still the value the VM
//! `PrivacyCommit` opcode writes; the private transfer stays closed until a circuit
//! proves all four lanes with real zero-knowledge masking.

use budlum_note_packing::poseidon;

/// Domain separator for nullifier derivation, ASCII "NULLIFER".
pub const DOMAIN_NULLIFIER: u64 = 0x4e55_4c4c_4946_4552;

/// How many permutation lanes a note commitment or nullifier keeps.
const PRIVACY_DIGEST_LANES: usize = 4;

/// A note commitment or nullifier: the first four lanes of one permutation of the
/// zero-padded input state, each a canonical Goldilocks element.
pub type PrivacyDigest = [u64; PRIVACY_DIGEST_LANES];

/// The first four lanes of the permutation of a 12-lane state.
fn privacy_digest_state(state: [u64; poseidon::WIDTH]) -> PrivacyDigest {
    let [l0, l1, l2, l3, ..] = poseidon::permute(state);
    [l0, l1, l2, l3]
}

/// The 32-byte public form of a digest: the four lanes, little-endian, in order.
/// This is the form an intent carries and the chain indexes.
#[must_use]
pub fn privacy_digest_bytes(digest: &PrivacyDigest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, lane) in out.chunks_exact_mut(8).zip(digest.iter()) {
        chunk.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// Lane 0 of the permutation of a 12-lane state: the value the VM `Poseidon`
/// opcode writes. It keeps its historical name so call sites do not churn.
#[must_use]
pub fn poseidon4_hash_state(state: [u64; poseidon::WIDTH]) -> u64 {
    poseidon::permute(state)[0]
}

/// Absorb up to the first lanes and zero the rest, as the VM does.
fn lanes(head: &[u64]) -> [u64; poseidon::WIDTH] {
    let mut state = [0u64; poseidon::WIDTH];
    for (lane, word) in state.iter_mut().zip(head.iter()) {
        *lane = *word;
    }
    state
}

#[must_use]
pub fn poseidon4_hash(a: u64, b: u64) -> u64 {
    poseidon4_hash_state(lanes(&[a, b]))
}

/// PrivacyCommit absorption: Poseidon3(amount, blinding, recipient).
#[must_use]
pub fn poseidon4_hash3(a: u64, b: u64, c: u64) -> u64 {
    poseidon4_hash_state(lanes(&[a, b, c]))
}

/// Note commitment: four lanes of the permutation of `(amount, blinding,
/// recipient_tag)`. The absorption order is the VM `PrivacyCommit` opcode's, so
/// lane 0 equals `poseidon4_hash3(amount, blinding, recipient_tag)`. Blinding is a
/// full field element (no u32 truncation).
#[must_use]
pub fn privacy_commit(amount: u64, blinding: u64, recipient_tag: u64) -> PrivacyDigest {
    privacy_digest_state(lanes(&[amount, blinding, recipient_tag]))
}

/// Nullifier: four lanes of the permutation of `(secret, DOMAIN_NULLIFIER)`.
#[must_use]
pub fn privacy_nullifier(secret: u64) -> PrivacyDigest {
    privacy_digest_state(lanes(&[secret, DOMAIN_NULLIFIER]))
}

// Packing is `budlum-note-packing`'s single definition, re-exported under the
// names the wallet already used. The chain indexes commitments and nullifiers
// by exactly these bytes, so the wallet must not hold its own copy of the
// rule: a one-byte divergence produces a nullifier the chain never recorded,
// and the spend it was meant to prevent goes through.
pub use budlum_note_packing::{field_from_hash, hash_from_field, is_packed};

/// Map a 32-byte Budlum address into a Goldilocks field tag (first 8 LE bytes
/// Reduced mod P). Used as PrivacyCommit recipient limb when full address
/// Does not fit in one field element.
#[must_use]
pub fn address_to_recipient_tag(addr: &[u8; 32]) -> u64 {
    // Destructured rather than sliced-and-`try_into`-ed. Both express "take
    // the first eight bytes", but slicing leaves a panic branch that the
    // compiler cannot see is dead, so the honest `.expect()` on it is a claim
    // a reader has to verify. A pattern on a fixed-size array is checked when
    // the crate is built: there is no branch left to reason about.
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *addr;
    let raw = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    // (accepted with documentation): `%` is not a
    // constant-time modular reduction and this fold consumes secret note
    // material. Accepted because wallet-core is unwired to any network or
    // consensus path (the node's own fold lives in bud-state, matching this
    // one byte-for-byte), so there is no remote observer to time against.
    // A constant-time rewrite happens in BOTH places together, if this ever
    // joins a hot path - changing one alone would split the two folds,
    // which is the worse bug.
    raw % budlum_note_packing::GOLDILOCKS_P
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_nullifier_constant_matches_spec() {
        assert_eq!(DOMAIN_NULLIFIER, 0x4e55_4c4c_4946_4552);
    }

    #[test]
    fn poseidon_two_vs_three_absorb_differ() {
        let a = poseidon4_hash(1, 2);
        let b = poseidon4_hash3(1, 2, 0);
        // State [1,2,0,...] vs [1,2,0,...] - hash3 with c=0 equals hash2
        assert_eq!(a, b);
        assert_ne!(poseidon4_hash3(1, 2, 3), a);
    }

    #[test]
    fn commit_nullifier_roundtrip_shapes() {
        let c = privacy_commit(100, 99, 7);
        let n = privacy_nullifier(0xA11CE);
        assert_eq!(c.len(), PRIVACY_DIGEST_LANES);
        assert!(c
            .iter()
            .all(|lane| *lane < budlum_note_packing::GOLDILOCKS_P));
        assert!(n
            .iter()
            .all(|lane| *lane < budlum_note_packing::GOLDILOCKS_P));
        assert_ne!(c, [0; PRIVACY_DIGEST_LANES]);
        assert_ne!(n, [0; PRIVACY_DIGEST_LANES]);
        assert_ne!(c, n);
    }

    /// A commitment and a nullifier keep four distinct lanes, not one lane
    /// repeated: the digest is about 256 bits wide, so a collision costs about
    /// 2^128 work instead of the 2^32 a single 64-bit lane allowed.
    #[test]
    fn a_privacy_digest_is_four_distinct_lanes() {
        for digest in [privacy_commit(100, 99, 7), privacy_nullifier(0xA11CE)] {
            let distinct: std::collections::BTreeSet<u64> = digest.iter().copied().collect();
            assert_eq!(distinct.len(), PRIVACY_DIGEST_LANES);
        }
        // Changing one input changes every lane.
        let a = privacy_commit(100, 99, 7);
        let b = privacy_commit(101, 99, 7);
        assert!(a.iter().zip(b.iter()).all(|(x, y)| x != y));
    }

    /// The public bytes are the four lanes, little-endian, in order.
    #[test]
    fn the_public_bytes_are_the_four_lanes_in_order() {
        let digest = privacy_commit(5, 6, 7);
        let bytes = privacy_digest_bytes(&digest);
        for (index, lane) in digest.iter().enumerate() {
            let start = index * 8;
            assert_eq!(bytes[start..start + 8], lane.to_le_bytes());
        }
    }

    /// The wallet computes exactly what the shared definition computes: the
    /// permutation of the zero-padded state. The shared definition is what the VM
    /// runs, and lane 0 of each digest is the value the VM opcode writes.
    #[test]
    fn the_wallet_hash_is_the_shared_permutation() {
        let mut state = [0u64; poseidon::WIDTH];
        state[..3].copy_from_slice(&[1, 2, 3]);
        let out = poseidon::permute(state);
        assert_eq!(poseidon4_hash3(1, 2, 3), out[0]);
        assert_eq!(privacy_commit(1, 2, 3), [out[0], out[1], out[2], out[3]]);
        state[2] = 0;
        assert_eq!(poseidon4_hash(1, 2), poseidon::permute(state)[0]);
        assert_eq!(privacy_nullifier(9)[0], poseidon4_hash(9, DOMAIN_NULLIFIER));
    }

    /// The round schedule the wallet runs is the one: 8 full and 22 partial rounds
    /// over a 12-lane state with a capacity of 4.
    #[test]
    fn the_round_schedule_is_the_shared_one() {
        assert_eq!(poseidon::WIDTH, 12);
        assert_eq!(poseidon::CAPACITY, 4);
        assert_eq!(poseidon::FULL_ROUNDS, 8);
        assert_eq!(poseidon::PARTIAL_ROUNDS, 22);
        assert_eq!(poseidon::ROUNDS, 30);
    }
}
