//! The forward-secure seed chain.
//!
//! Every chain epoch a key can sign has its own secret seed, and the seeds
//! are links of one hash chain:
//!
//! ```text
//! link_0     = H(SEED_CHAIN_START, root_seed)
//! link_{p+1} = H(SEED_CHAIN_STEP, link_p || p_le)
//! seed_p     = H(EPOCH_SEED, link_p || p_le)
//! ```
//!
//! `p` is the absolute chain epoch, so one root seed covers every era of a
//! key: era `k` of a tree of `L` leaves holds positions `k * L .. (k + 1) * L`.
//! A device keeps only the link of the position it signs next. Moving the
//! chain forward overwrites the link, and no link can be computed from a later
//! one, so a device taken at position `p` yields no seed of any position below
//! `p`: the signatures it already published cannot be forged from what it
//! still holds. That is the forward security; the verifier never sees a link.

use crate::domains;
use crate::error::BpqsError;
use crate::hash::BpqsHash;

/// One device's position on the seed chain. The link is wiped on drop and on
/// every step.
pub struct SeedChain {
    link: [u8; 32],
    position: u64,
}

impl core::fmt::Debug for SeedChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeedChain")
            .field("link", &"[redacted]")
            .field("position", &self.position)
            .finish()
    }
}

impl SeedChain {
    /// The chain of `root_seed`, at position 0.
    #[must_use]
    pub fn start<H: BpqsHash>(root_seed: &[u8; 32]) -> Self {
        Self {
            link: H::digest32(domains::SEED_CHAIN_START, &[root_seed]),
            position: 0,
        }
    }

    /// A chain resumed from a stored link: the persisted state of a device
    /// that no longer keeps its root seed.
    ///
    /// exposed for: the device key file, which stores the link and its
    /// position instead of the root seed once the tree is built.
    #[must_use]
    pub fn from_link(link: [u8; 32], position: u64) -> Self {
        Self { link, position }
    }

    /// The position whose seed this chain yields.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// The current link, for the device's persisted state. It is a secret:
    /// whoever holds it can sign every position from here on.
    ///
    /// exposed for: the device key file (see [`SeedChain::from_link`]).
    #[must_use]
    pub fn link(&self) -> [u8; 32] {
        self.link
    }

    /// A second handle on the same position, for a walk that must not move
    /// the device's own chain (the tree build).
    #[must_use]
    pub(crate) fn fork(&self) -> Self {
        Self {
            link: self.link,
            position: self.position,
        }
    }

    /// Move forward to `position`, overwriting every link below it.
    ///
    /// # Errors
    ///
    /// [`BpqsError::Malformed`] for a position below the current one: the
    /// chain never walks back, and the links below are gone.
    pub fn advance_to<H: BpqsHash>(&mut self, position: u64) -> Result<(), BpqsError> {
        if position < self.position {
            return Err(BpqsError::Malformed(
                "the seed chain cannot move back to an earlier position",
            ));
        }
        while self.position < position {
            let next = H::digest32(
                domains::SEED_CHAIN_STEP,
                &[&self.link, &self.position.to_le_bytes()],
            );
            self.link = next;
            core::hint::black_box(&mut self.link);
            self.position = self
                .position
                .checked_add(1)
                .ok_or(BpqsError::Malformed("seed chain position overflow"))?;
        }
        Ok(())
    }

    /// The secret seed of the current position. The caller wipes it after use.
    #[must_use]
    pub fn epoch_seed<H: BpqsHash>(&self) -> [u8; 32] {
        H::digest32(
            domains::EPOCH_SEED,
            &[&self.link, &self.position.to_le_bytes()],
        )
    }
}

impl Drop for SeedChain {
    fn drop(&mut self) {
        self.link.fill(0);
        core::hint::black_box(&mut self.link);
    }
}

#[cfg(test)]
mod seed_chain_tests {
    use super::*;
    use crate::hash::Sha3_256Hash as H;

    #[test]
    fn a_step_is_deterministic_and_one_way() {
        let mut a = SeedChain::start::<H>(&[7; 32]);
        let mut b = SeedChain::start::<H>(&[7; 32]);
        assert_eq!(a.epoch_seed::<H>(), b.epoch_seed::<H>());
        let first = a.epoch_seed::<H>();
        a.advance_to::<H>(3).unwrap();
        b.advance_to::<H>(1).unwrap();
        b.advance_to::<H>(3).unwrap();
        assert_eq!(a.link(), b.link(), "the walk does not depend on the stride");
        assert_ne!(a.epoch_seed::<H>(), first);
        assert!(a.advance_to::<H>(2).is_err(), "the chain never walks back");
        assert_eq!(a.position(), 3);
    }

    #[test]
    fn a_resumed_link_continues_the_same_chain() {
        let mut device = SeedChain::start::<H>(&[9; 32]);
        device.advance_to::<H>(5).unwrap();
        let mut resumed = SeedChain::from_link(device.link(), device.position());
        device.advance_to::<H>(8).unwrap();
        resumed.advance_to::<H>(8).unwrap();
        assert_eq!(device.epoch_seed::<H>(), resumed.epoch_seed::<H>());
    }

    #[test]
    fn positions_and_roots_separate_the_seeds() {
        let a = SeedChain::start::<H>(&[1; 32]);
        let b = SeedChain::start::<H>(&[2; 32]);
        assert_ne!(a.epoch_seed::<H>(), b.epoch_seed::<H>());
        let mut c = a.fork();
        c.advance_to::<H>(1).unwrap();
        assert_ne!(a.epoch_seed::<H>(), c.epoch_seed::<H>());
        assert_ne!(a.link(), c.link());
    }
}
