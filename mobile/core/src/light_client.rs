//! The mobile light client's trust anchor.
//!
//! Binds the single wire-type definitions in `budlum_types::checkpoint` and the
//! dual-lane finality verifier in `budlum_types::ldf`. The anchor moves only
//! through a checkpoint proof the phone verified itself: both lane member lists
//! hash to the trusted roots and each lane holds two thirds. When the lane sets
//! change, the anchor follows the checkpoint that commits the next ones
//! (`bud_getLdfRotationProof`) or, after a longer absence, the deep lock, whose
//! bridge needs more than one third of the committee the phone already trusts.
//! There is no lattice
//! signature, no BLS-only path and no way to hand the client a checkpoint
//! someone else verified.

pub use budlum_types::checkpoint::{
    is_canonical_hash, CheckpointSummary, CheckpointVerifyError, FinalityCert, TrustedCheckpoint,
    ValidatorEntry, ValidatorSetSnapshot, VerifiedCheckpoint,
};
pub use budlum_types::ldf::{
    follow_checkpoint, follow_deep_lock, verify_ldf_checkpoint, LdfCheckpointProof, LdfTrust,
    LdfVerifyError, VerifiedLdfCheckpoint,
};

/// Mobile light client anchored at a [`TrustedCheckpoint`] and the lane sets
/// of its [`LdfTrust`].
#[derive(Debug, Clone)]
pub struct MobileLightClient {
    trusted: TrustedCheckpoint,
    ldf: LdfTrust,
}

/// Hex of a 32-byte digest, the canonical form [`TrustedCheckpoint`] carries.
fn hex32(bytes: &[u8; 32]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

impl MobileLightClient {
    /// Bootstrap a mobile light client from a canonical [`TrustedCheckpoint`]
    /// and the lane sets trusted at it (genesis, or the last deep lock).
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointVerifyError::MalformedHash`] if either anchor digest
    /// is not a canonical 64-character lowercase hex string, and
    /// [`CheckpointVerifyError::TrustBinding`] if the anchor's set hash is not
    /// the root of lane A in force or the anchor lies below the trusted height.
    pub fn new(trusted: TrustedCheckpoint, ldf: LdfTrust) -> Result<Self, CheckpointVerifyError> {
        trusted.validate()?;
        if trusted.set_hash != hex32(&ldf.lane_a_in_force()) {
            return Err(CheckpointVerifyError::TrustBinding(
                "the anchor's set hash is not lane A's trusted root".into(),
            ));
        }
        if trusted.height < ldf.height {
            return Err(CheckpointVerifyError::TrustBinding(
                "the anchor lies below the trusted lane sets".into(),
            ));
        }
        Ok(Self { trusted, ldf })
    }

    /// Current trusted anchor.
    #[must_use]
    pub const fn trusted(&self) -> &TrustedCheckpoint {
        &self.trusted
    }

    /// The lane sets the client trusts.
    #[must_use]
    pub const fn ldf_trust(&self) -> &LdfTrust {
        &self.ldf
    }

    /// Chain identifier bound by this client.
    #[must_use]
    pub const fn chain_id(&self) -> u64 {
        self.ldf.chain_id
    }

    /// Verify `proof` and move the anchor strictly forward to its checkpoint,
    /// with the lane sets the checkpoint hands over to. A proof that carries a
    /// deep lock the trust can follow moves its anchor too.
    ///
    /// # Errors
    ///
    /// Every refusal of [`follow_checkpoint`] and [`follow_deep_lock`], and
    /// [`LdfVerifyError::NotForward`] when the checkpoint does not pass the
    /// anchor. On error nothing moves.
    pub fn advance(
        &mut self,
        proof: &LdfCheckpointProof,
    ) -> Result<VerifiedLdfCheckpoint, LdfVerifyError> {
        let (next, verified) = if proof.deep_lock.is_some() {
            let next = follow_deep_lock(&self.ldf, proof)?;
            follow_checkpoint(&next, proof)?
        } else {
            follow_checkpoint(&self.ldf, proof)?
        };
        if verified.height <= self.trusted.height {
            return Err(LdfVerifyError::NotForward);
        }
        self.trusted = TrustedCheckpoint {
            height: verified.height,
            block_hash: hex32(&verified.block_hash),
            set_hash: hex32(&next.lane_a_in_force()),
        };
        self.ldf = next;
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trust() -> LdfTrust {
        LdfTrust {
            chain_id: 7,
            policy_id: 1,
            deep_lock_interval: 1200,
            height: 0,
            lane_a_root: [0x22; 32],
            lane_b_root: [0x33; 32],
            deep_lock: None,
            committee: Vec::new(),
            disabled_schemes: Vec::new(),
            epoch_blocks: 0,
            verified_height: 0,
            current_sets: None,
            next_sets: None,
        }
    }

    fn anchor() -> TrustedCheckpoint {
        TrustedCheckpoint {
            height: 100,
            block_hash: "11".repeat(32),
            set_hash: "22".repeat(32),
        }
    }

    #[test]
    fn the_anchor_is_bound_to_lane_a_s_trusted_root() {
        let client = MobileLightClient::new(anchor(), trust()).unwrap();
        assert_eq!(client.chain_id(), 7);
        assert!(matches!(
            MobileLightClient::new(
                TrustedCheckpoint {
                    set_hash: "55".repeat(32),
                    ..anchor()
                },
                trust()
            ),
            Err(CheckpointVerifyError::TrustBinding(_))
        ));
        assert!(MobileLightClient::new(
            TrustedCheckpoint {
                block_hash: "XY".repeat(32),
                ..anchor()
            },
            trust()
        )
        .is_err());
    }
}
