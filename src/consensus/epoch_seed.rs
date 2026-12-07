//! The HCLE epoch seed: what every selection that must not bend to block
//! content draws from (the lock order and the work-lane committee, B.U.D.
//! placement, renewal holders, retirement successors and board members).
//!
//! The seed of epoch `e` hashes the HCLE reveals the chain accepted in
//! epoch `e - 2`, in block order. A reveal opens a hash chain its validator
//! committed before the epoch began, so a proposer cannot choose it; no
//! block hash, transaction order, ladder value or echo digest enters the
//! seed, and the seed is fixed a whole epoch before it is used. The one
//! bias left is a proposer withholding its own reveal.
//!
//! WIRING: the block step absorbs each reveal it accepts
//! ([`EpochSeeds::absorb`]); the epoch boundary derives the new epoch's
//! seed ([`EpochSeeds::seed`]), hands it to the LDF lock order and to the
//! B.U.D. epoch step, and prunes the digests no later seed reads.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::KeyedMerkle;

/// How many epochs back the reveals a seed hashes come from.
pub const SEED_LOOKBACK_EPOCHS: u64 = 2;

/// The running digest of one epoch's reveals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealDigest {
    /// Reveals absorbed so far.
    pub count: u64,
    /// `H(tag, previous digest, reveal)` over the reveals in block order.
    pub digest: [u8; 32],
}

/// The reveal digests of the epochs a later seed still reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochSeeds {
    reveals: BTreeMap<u64, RevealDigest>,
}

impl EpochSeeds {
    /// Absorb a reveal the chain accepted in `epoch`.
    pub fn absorb(&mut self, epoch: u64, reveal: &[u8; 32]) {
        let entry = self.reveals.entry(epoch).or_default();
        entry.digest = hash_fields_bytes(&[b"BDLM_HCLE_REVEALS_V1", &entry.digest, reveal]);
        entry.count = entry.count.saturating_add(1);
    }

    /// The reveal digest of `epoch`, if any reveal was absorbed in it.
    #[must_use]
    pub fn digest_of(&self, epoch: u64) -> Option<RevealDigest> {
        self.reveals.get(&epoch).copied()
    }

    /// The seed of `epoch`: the reveals of epoch `epoch - 2`. An epoch
    /// whose source epoch had no reveal still gets a seed of its own, from
    /// the chain and the epoch alone.
    #[must_use]
    pub fn seed(&self, chain_id: u64, epoch: u64) -> [u8; 32] {
        let source = epoch
            .checked_sub(SEED_LOOKBACK_EPOCHS)
            .and_then(|s| self.digest_of(s))
            .unwrap_or_default();
        seed_from(chain_id, epoch, &source)
    }

    /// Drop the digests no seed of `epoch` or later reads.
    pub fn prune(&mut self, epoch: u64) {
        self.reveals
            .retain(|e, _| e.saturating_add(SEED_LOOKBACK_EPOCHS) >= epoch);
    }

    /// Whether no digest is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.reveals.is_empty()
    }

    /// The committed root of the digests.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(b"BDLM_HCLE_REVEALS_ROOT_V1");
        for (epoch, d) in &self.reveals {
            tree.insert(
                epoch.to_be_bytes().to_vec(),
                hash_fields_bytes(&[&d.count.to_le_bytes(), &d.digest]),
            );
        }
        tree.root()
    }
}

/// The seed of `epoch` from the reveal digest of its source epoch.
#[must_use]
pub fn seed_from(chain_id: u64, epoch: u64, source: &RevealDigest) -> [u8; 32] {
    hash_fields_bytes(&[
        b"BDLM_HCLE_EPOCH_SEED_V1",
        &chain_id.to_le_bytes(),
        &epoch.to_le_bytes(),
        &source.count.to_le_bytes(),
        &source.digest,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seed_reads_the_reveals_of_two_epochs_back() {
        let mut seeds = EpochSeeds::default();
        let bare = seeds.seed(7, 5);
        seeds.absorb(3, &[1; 32]);
        let with_reveal = seeds.seed(7, 5);
        assert_ne!(bare, with_reveal, "epoch 5 reads epoch 3");
        // Reveals of later epochs do not move the seed of epoch 5.
        seeds.absorb(4, &[2; 32]);
        seeds.absorb(5, &[3; 32]);
        assert_eq!(seeds.seed(7, 5), with_reveal);
        // The order of reveals is part of the seed.
        let mut a = EpochSeeds::default();
        a.absorb(1, &[1; 32]);
        a.absorb(1, &[2; 32]);
        let mut b = EpochSeeds::default();
        b.absorb(1, &[2; 32]);
        b.absorb(1, &[1; 32]);
        assert_ne!(a.seed(7, 3), b.seed(7, 3));
        // Another chain or another epoch is another seed.
        assert_ne!(seeds.seed(7, 5), seeds.seed(8, 5));
        assert_ne!(seeds.seed(7, 0), seeds.seed(7, 1));
    }

    #[test]
    fn pruning_keeps_what_the_next_seeds_read() {
        let mut seeds = EpochSeeds::default();
        for e in 0..6u64 {
            seeds.absorb(e, &[u8::try_from(e).unwrap(); 32]);
        }
        let next = seeds.seed(9, 6);
        let after = seeds.seed(9, 7);
        seeds.prune(6);
        assert_eq!(seeds.digest_of(3), None);
        assert_eq!(seeds.seed(9, 6), next);
        assert_eq!(seeds.seed(9, 7), after);
        seeds.prune(100);
        assert!(seeds.is_empty());
    }

    /// Golden vectors: two reveals in epoch 1 and the seed of epoch 3 on
    /// chain 1, worked out by a second implementation of the same hashes.
    #[test]
    fn the_seed_matches_its_golden_vector() {
        let mut seeds = EpochSeeds::default();
        seeds.absorb(1, &[0x11; 32]);
        seeds.absorb(1, &[0x22; 32]);
        let digest = seeds.digest_of(1).unwrap();
        assert_eq!(digest.count, 2);
        assert_eq!(hex::encode(digest.digest), GOLDEN_DIGEST);
        assert_eq!(hex::encode(seeds.seed(1, 3)), GOLDEN_SEED);
        assert_eq!(
            hex::encode(EpochSeeds::default().seed(1, 0)),
            GOLDEN_BARE_SEED
        );
    }

    const GOLDEN_DIGEST: &str = "30f297b77c5ab4d8f565bef575c50c065059c9ac92c260612536419c4f726f91";
    const GOLDEN_SEED: &str = "841ef0beb87ce8a9aade5746b11e299d695c4fa18acc914d934764689635d681";
    const GOLDEN_BARE_SEED: &str =
        "c56fa27ece8bb168c26b6294868b46d81b31be94f5884c2dd7e2c8202c056278";
}
