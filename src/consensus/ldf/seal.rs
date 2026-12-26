//! The producer's seal (T0).
//!
//! A block carries two producer signatures over its hash: the Ed25519
//! identity signature, while the chain verifies Ed25519, and the seal, the
//! role 0 (block) signature of the producer's live lane A key at the block's
//! slot under `BDLM/LDF/SEAL/V2` ([`crate::core::block::seal_message`]). A
//! producer whose lane A key moves one slot per block, as every production
//! key does, must seal: a block without the seal is invalid. Once Ed25519 is
//! disabled the identity signature must be empty and the seal is the only
//! producer signature, so a block whose producer holds no sealing key is
//! invalid too.
//!
//! Double signing is proven by two seals, never by two Ed25519 signatures
//! alone ([`seals_prove_double_sign`]): a broken classical key must not be
//! able to burn a validator's bond.

use super::sig::{Lane, LaneKey, LaneRole};
use super::LdfState;
use crate::consensus::pos::SlashingEvidence;
use crate::core::block::{Block, BlockHeader};

/// Why a block's seal was refused.
///
/// exposed for: the error of the seal check; the block check prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// The producer holds a sealing key and the block carries no seal.
    Missing,
    /// The seal does not verify under the producer's live lane A key.
    Bad,
    /// The block carries a seal its producer has no sealing key for.
    Unexpected,
    /// Ed25519 is disabled and the producer has no sealing key: nothing
    /// identifies it.
    NoIdentity,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "the block carries no seal",
            Self::Bad => "the seal does not verify under the producer's lane A key",
            Self::Unexpected => "the block carries a seal its producer has no sealing key for",
            Self::NoIdentity => "Ed25519 is disabled and the producer holds no sealing key",
        })
    }
}

impl std::error::Error for SealError {}

/// The key that seals the blocks of `producer` at `height`: its live lane A
/// key ([`super::lanes::LaneMember::live_key`]) when that key moves one slot
/// per block. A test key whose slot spans a checkpoint has one block leaf for
/// many blocks and does not seal.
#[must_use]
pub fn sealing_key(ldf: &LdfState, producer: &[u8; 32], height: u64) -> Option<LaneKey> {
    ldf.lane_a
        .get(producer)?
        .live_key(height, &ldf.dead_lane_schemes)
        .filter(|key| key.window() == 1)
        .cloned()
}

/// Check the seal of `block` against the lane A record of the chain before
/// it. `ed25519_verifies` says whether the chain still takes Ed25519.
///
/// # Errors
///
/// [`SealError`] for a missing, bad or unexpected seal, or a block with no
/// producer signature the chain still takes.
pub fn check_block_seal(
    block: &Block,
    ldf: &LdfState,
    ed25519_verifies: bool,
) -> Result<(), SealError> {
    if block.index == 0 {
        return Ok(());
    }
    let producer = block.producer.ok_or(SealError::NoIdentity)?;
    match sealing_key(ldf, &producer.0, block.index) {
        Some(key) => {
            if block.seal.is_empty() {
                return Err(SealError::Missing);
            }
            key.verify_role(
                LaneRole::Block,
                block.index,
                &block.seal_message(),
                &block.seal,
            )
            .map(|_| ())
            .map_err(|_| SealError::Bad)
        }
        None if !ed25519_verifies => Err(SealError::NoIdentity),
        None if !block.seal.is_empty() => Err(SealError::Unexpected),
        None => Ok(()),
    }
}

/// Every lane A key `producer` signs or signed with: its keys in the lane set,
/// its registered standby, next-era key and standby, and the keys it replaced
/// within the evidence window.
fn producer_keys(ldf: &LdfState, producer: &[u8; 32]) -> Vec<LaneKey> {
    let mut keys = Vec::new();
    if let Some(member) = ldf.lane_a.get(producer) {
        keys.extend(member.keys().cloned());
    }
    keys.extend(ldf.lane_a_standby.get(producer).cloned());
    keys.extend(ldf.lane_a_next.get(producer).cloned());
    keys.extend(ldf.lane_a_next_standby.get(producer).cloned());
    let past = ldf.past_keys.get(producer).into_iter().flatten();
    let past = past.filter(|past| past.lane == Lane::A);
    keys.extend(past.map(|past| past.key.clone()));
    keys
}

/// Whether `header` carries a seal of one of `keys` over its own hash.
fn sealed_by(header: &BlockHeader, keys: &[LaneKey]) -> bool {
    !header.seal.is_empty()
        && header.hash == header.calculate_hash()
        && keys.iter().any(|key| {
            key.verify_role(
                LaneRole::Block,
                header.index,
                &header.seal_message(),
                &header.seal,
            )
            .is_ok()
        })
}

/// Whether `header` carries a seal of its producer's lane A keys. A block that
/// does not is no half of a double-sign proof, whoever's name it carries.
#[must_use]
pub fn sealed_by_its_producer(header: &BlockHeader, ldf: &LdfState) -> bool {
    header
        .producer
        .is_some_and(|producer| sealed_by(header, &producer_keys(ldf, &producer.0)))
}

/// Whether both headers of `evidence` carry a seal of the producer's lane A
/// keys: the only proof of a double sign the chain takes. The structural
/// rules (one height, one producer, two hashes) are
/// [`crate::consensus::pos::slashing_evidence_is_valid`].
#[must_use]
pub fn seals_prove_double_sign(evidence: &SlashingEvidence, ldf: &LdfState) -> bool {
    let Some(producer) = evidence.header1.producer else {
        return false;
    };
    // Guardrail 10: one seal per member and slot. Two sealed hashes at one
    // height break it; the same hash twice is not evidence.
    let messages = if evidence.header1.hash == evidence.header2.hash {
        1
    } else {
        2
    };
    if evidence.header1.index != evidence.header2.index
        || crate::core::constitution::guard::check_one_seal_per_lane_per_slot(messages).is_ok()
    {
        return false;
    }
    let keys = producer_keys(ldf, &producer.0);
    !keys.is_empty() && sealed_by(&evidence.header1, &keys) && sealed_by(&evidence.header2, &keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ldf::lanes::{LaneMember, LaneSet};
    use crate::consensus::ldf::sig::{Lane, LaneSigner};
    use crate::core::address::Address;

    const PRODUCER: [u8; 32] = [7; 32];

    /// A lane A record whose only member is `PRODUCER` with `signer`'s key.
    fn ldf_with(signer: &LaneSigner) -> LdfState {
        let mut set = LaneSet::new(Lane::A);
        set.insert(LaneMember {
            id: PRODUCER,
            weight: 1,
            key: signer.key(),
            export_key: Vec::new(),
            next: None,
            standby: None,
        })
        .unwrap();
        LdfState {
            lane_a: set,
            ..LdfState::default()
        }
    }

    fn block_at(height: u64, nonce: u64) -> Block {
        let mut block = Block::new(height, "ab".repeat(32), vec![]);
        block.producer = Some(Address(PRODUCER));
        block.nonce = nonce;
        block.hash = block.calculate_hash();
        block
    }

    fn seal(block: &mut Block, signer: &mut LaneSigner) {
        block.seal = signer
            .sign_role(block.index, LaneRole::Block, &block.seal_message())
            .unwrap();
    }

    #[test]
    fn block_without_seal_is_invalid() {
        // A key that moves one slot per block seals every block.
        let mut signer = LaneSigner::budl_test([1; 32], 1).unwrap();
        let ldf = ldf_with(&signer);
        let mut block = block_at(3, 0);
        assert_eq!(
            check_block_seal(&block, &ldf, true),
            Err(SealError::Missing)
        );
        seal(&mut block, &mut signer);
        assert_eq!(check_block_seal(&block, &ldf, true), Ok(()));
        // A seal over another block, or at another slot, does not verify.
        let mut other = block.clone();
        other.nonce = 1;
        other.hash = other.calculate_hash();
        assert_eq!(check_block_seal(&other, &ldf, true), Err(SealError::Bad));
        let mut moved = block.clone();
        moved.index = 4;
        moved.hash = moved.calculate_hash();
        assert_eq!(check_block_seal(&moved, &ldf, true), Err(SealError::Bad));
    }

    #[test]
    fn a_block_without_a_sealing_key_needs_ed25519() {
        // A test key whose slot spans a checkpoint does not seal.
        let signer = LaneSigner::budl_test([1; 32], 5).unwrap();
        let ldf = ldf_with(&signer);
        let mut block = block_at(3, 0);
        assert_eq!(check_block_seal(&block, &ldf, true), Ok(()));
        assert_eq!(
            check_block_seal(&block, &ldf, false),
            Err(SealError::NoIdentity)
        );
        block.seal = vec![1; 8];
        assert_eq!(
            check_block_seal(&block, &ldf, true),
            Err(SealError::Unexpected)
        );
    }

    #[test]
    fn a_disabled_ed25519_leaves_the_seal_as_the_producer_signature() {
        let mut signer = LaneSigner::budl_test([1; 32], 1).unwrap();
        let ldf = ldf_with(&signer);
        let mut block = block_at(2, 0);
        seal(&mut block, &mut signer);
        assert_eq!(check_block_seal(&block, &ldf, false), Ok(()));
        use crate::crypto::scheme::{SchemeId, SchemeStatus, TransitionSource};
        let mut registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            registry
                .transition_scheme(SchemeId::ED25519, to, TransitionSource::ProtocolCutoff)
                .unwrap();
        }
        // The identity signature must be empty once Ed25519 is disabled.
        assert!(block.verify_signature_in(&registry));
        block.signature = Some(vec![0; 64]);
        assert!(!block.verify_signature_in(&registry));
    }

    #[test]
    fn ed25519_only_equivocation_evidence_is_rejected() {
        let mut signer = LaneSigner::budl_test([1; 32], 1).unwrap();
        let ldf = ldf_with(&signer);
        let key = crate::crypto::primitives::KeyPair::generate().unwrap();
        let mut a = block_at(4, 0);
        let mut b = block_at(4, 0);
        b.timestamp += 1;
        for block in [&mut a, &mut b] {
            block.sign(&key);
            block.producer = Some(Address(PRODUCER));
            block.hash = block.calculate_hash();
        }
        let evidence = |a: &Block, b: &Block| {
            SlashingEvidence::new(
                BlockHeader::from_block(a),
                BlockHeader::from_block(b),
                a.signature.clone().unwrap_or_default(),
                b.signature.clone().unwrap_or_default(),
            )
        };
        // Two blocks of one slot with only the identity signature prove
        // nothing.
        assert!(!seals_prove_double_sign(&evidence(&a, &b), &ldf));
        assert!(!crate::consensus::pos::slashing_evidence_is_valid(
            &evidence(&a, &b)
        ));
        // Two seals of one slot over two blocks do.
        seal(&mut a, &mut signer);
        let mut twin = LaneSigner::budl_test([1; 32], 1).unwrap();
        seal(&mut b, &mut twin);
        assert!(seals_prove_double_sign(&evidence(&a, &b), &ldf));
        assert!(crate::consensus::pos::slashing_evidence_is_valid(
            &evidence(&a, &b)
        ));
        // An honest producer seals every height once: the seals of two heights
        // are no offence, nor is one block shown twice.
        let mut honest = LaneSigner::budl_test([1; 32], 1).unwrap();
        let mut next = block_at(5, 0);
        seal(&mut next, &mut honest);
        assert!(!seals_prove_double_sign(&evidence(&a, &next), &ldf));
        assert!(!seals_prove_double_sign(&evidence(&a, &a), &ldf));
        // A seal of another key does not.
        let mut stranger = LaneSigner::budl_test([2; 32], 1).unwrap();
        seal(&mut b, &mut stranger);
        assert!(!seals_prove_double_sign(&evidence(&a, &b), &ldf));
    }
}
