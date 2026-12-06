//! The forward-secure seed chain.
//!
//! Leaf seeds form a hash chain: the seed of leaf `i + 1` is the SHAKE-256
//! image of the seed of leaf `i`. The chain keeps one seed, at its ratchet
//! position; every seed below the position is gone and cannot be recomputed,
//! so a node that is taken over later cannot sign with an old leaf.
//!
//! The ratchet does not have to sit at the last used leaf. A validator may
//! still need the vote leaves of a checkpoint that is older than its latest
//! proposal leaf, so the node advances the ratchet to the lowest leaf it may
//! still need, and signing a leaf above the position walks forward from it
//! without moving it.
//!
//! Eras form a second chain over the era master seeds, so the master of a
//! finished era is erased with the era.
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use zeroize::Zeroize;

use crate::error::Error;
use crate::params::N;
use crate::shake::shake256_32;

/// Domain tag of every derivation in this module.
pub(crate) const TAG_FS: &[u8] = b"BDLM_BPQS2_FS_V1";

const SUB_FIRST_SEED: u8 = 0x00;
const SUB_NEXT_SEED: u8 = 0x01;
const SUB_PK_SEED: u8 = 0x02;
const SUB_NEXT_ERA: u8 = 0x03;

fn derive(sub: u8, a: &[u8; N], era: Option<u32>) -> [u8; N] {
    let mut perms = 0;
    let len = [TAG_FS.len() as u8];
    match era {
        Some(e) => shake256_32(&[&len, TAG_FS, &[sub], a, &e.to_be_bytes()], &mut perms),
        None => shake256_32(&[&len, TAG_FS, &[sub], a], &mut perms),
    }
}

/// The public seed of an era.
pub(crate) fn era_pk_seed(era_master: &[u8; N], era: u32) -> [u8; N] {
    derive(SUB_PK_SEED, era_master, Some(era))
}

/// The master seed of the era after `era`. The caller erases the old one
/// once the new era's key is registered.
pub fn next_era_master(era_master: &[u8; N], era: u32) -> [u8; N] {
    derive(SUB_NEXT_ERA, era_master, Some(era))
}

fn next_seed(seed: &[u8; N]) -> [u8; N] {
    derive(SUB_NEXT_SEED, seed, None)
}

/// The forward-secure chain of leaf seeds of one era.
#[derive(Clone)]
pub struct SeedChain {
    position: u32,
    seed: [u8; N],
}

impl Drop for SeedChain {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl core::fmt::Debug for SeedChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeedChain")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl SeedChain {
    /// The chain at leaf 0 of `era`.
    pub(crate) fn start(era_master: &[u8; N], era: u32) -> Self {
        Self {
            position: 0,
            seed: derive(SUB_FIRST_SEED, era_master, Some(era)),
        }
    }

    /// The ratchet position: the lowest leaf whose seed still exists.
    pub fn position(&self) -> u32 {
        self.position
    }

    /// The seed of `leaf`, walking forward from the ratchet.
    ///
    /// # Errors
    ///
    /// [`Error::SeedErased`] when `leaf` is below the ratchet.
    pub(crate) fn seed_at(&self, leaf: u32) -> Result<[u8; N], Error> {
        if leaf < self.position {
            return Err(Error::SeedErased(leaf));
        }
        let mut s = self.seed;
        for _ in self.position..leaf {
            let n = next_seed(&s);
            s.zeroize();
            s = n;
        }
        Ok(s)
    }

    /// Move the ratchet up to `leaf`, erasing every seed below it. A lower
    /// `leaf` is a no-op: the ratchet never moves back.
    pub fn advance_to(&mut self, leaf: u32) {
        if leaf <= self.position {
            return;
        }
        // seed_at cannot fail for leaf > position.
        if let Ok(s) = self.seed_at(leaf) {
            self.seed.zeroize();
            self.seed = s;
            self.position = leaf;
        }
    }

    /// The chain state as the key file stores it: position then seed.
    pub fn to_bytes(&self) -> [u8; 4 + N] {
        let mut out = [0u8; 4 + N];
        out[..4].copy_from_slice(&self.position.to_be_bytes());
        out[4..].copy_from_slice(&self.seed);
        out
    }

    /// Read a chain state written by [`SeedChain::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::WrongLength`] for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 4 + N {
            return Err(Error::WrongLength {
                expected: 4 + N,
                got: bytes.len(),
            });
        }
        let mut p = [0u8; 4];
        p.copy_from_slice(&bytes[..4]);
        let mut seed = [0u8; N];
        seed.copy_from_slice(&bytes[4..]);
        Ok(Self {
            position: u32::from_be_bytes(p),
            seed,
        })
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    #[test]
    fn the_ratchet_erases_and_never_moves_back() {
        let mut chain = SeedChain::start(&[1u8; N], 0);
        let s5 = chain.seed_at(5).expect("above the ratchet");
        chain.advance_to(3);
        assert_eq!(chain.position(), 3);
        assert_eq!(chain.seed_at(5).expect("still above"), s5);
        assert_eq!(chain.seed_at(2), Err(Error::SeedErased(2)));
        chain.advance_to(1);
        assert_eq!(chain.position(), 3);
        let back = SeedChain::from_bytes(&chain.to_bytes()).expect("round trip");
        assert_eq!(back.seed_at(5).expect("same chain"), s5);
    }

    #[test]
    fn eras_and_seeds_are_separated() {
        let m = [2u8; N];
        assert_ne!(
            SeedChain::start(&m, 0).seed_at(0).expect("leaf 0"),
            SeedChain::start(&m, 1).seed_at(0).expect("leaf 0")
        );
        assert_ne!(era_pk_seed(&m, 0), era_pk_seed(&m, 1));
        assert_ne!(next_era_master(&m, 0), m);
    }
}
