//! The mobile light client's trust anchor (K-G.6).
//!
//! Binds the single wire-type and quorum definitions in
//! `budlum_types::checkpoint`. A checkpoint moves the anchor only once its LDF
//! certificate verified; there is no lattice signature and no BLS-only path.

pub use budlum_types::checkpoint::{
    is_canonical_hash, CheckpointSummary, CheckpointVerifyError, FinalityCert, TrustedCheckpoint,
    ValidatorEntry, ValidatorSetSnapshot, VerifiedCheckpoint,
};

/// Mobile light client anchored at a single [`TrustedCheckpoint`].
#[derive(Debug, Clone)]
pub struct MobileLightClient {
    trusted: TrustedCheckpoint,
    chain_id: u64,
}

impl MobileLightClient {
    /// Bootstrap a mobile light client from a canonical [`TrustedCheckpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointVerifyError::MalformedHash`] if either anchor digest
    /// is not a canonical 64-character lowercase hex string.
    pub fn new(trusted: TrustedCheckpoint, chain_id: u64) -> Result<Self, CheckpointVerifyError> {
        trusted.validate()?;
        Ok(Self { trusted, chain_id })
    }

    /// Current trusted anchor.
    #[must_use]
    pub const fn trusted(&self) -> &TrustedCheckpoint {
        &self.trusted
    }

    /// Chain identifier bound by this client.
    #[must_use]
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Move the trust anchor strictly forward to `verified` within the currently
    /// trusted validator set.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointVerifyError::NotForward`] if `verified.height` does
    /// not advance, or [`CheckpointVerifyError::SetChanged`] if `verified.set_hash`
    /// differs from the trusted validator set.
    pub fn advance(&mut self, verified: &VerifiedCheckpoint) -> Result<(), CheckpointVerifyError> {
        if verified.height <= self.trusted.height {
            return Err(CheckpointVerifyError::NotForward {
                trusted: self.trusted.height,
                candidate: verified.height,
            });
        }
        if verified.set_hash != self.trusted.set_hash {
            return Err(CheckpointVerifyError::SetChanged {
                trusted: self.trusted.set_hash.clone(),
                candidate: verified.set_hash.clone(),
            });
        }
        self.trusted = TrustedCheckpoint {
            height: verified.height,
            block_hash: verified.block_hash.clone(),
            set_hash: verified.set_hash.clone(),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor() -> TrustedCheckpoint {
        TrustedCheckpoint {
            height: 100,
            block_hash: "11".repeat(32),
            set_hash: "22".repeat(32),
        }
    }

    #[test]
    fn the_anchor_moves_only_forward_within_its_set() {
        let mut client = MobileLightClient::new(anchor(), 7).unwrap();
        let mut next = VerifiedCheckpoint {
            height: 200,
            block_hash: "33".repeat(32),
            set_hash: "22".repeat(32),
            epoch: 4,
            state_root: "44".repeat(32),
        };
        client.advance(&next).unwrap();
        assert_eq!(client.trusted().height, 200);
        assert!(matches!(
            client.advance(&next),
            Err(CheckpointVerifyError::NotForward { .. })
        ));
        next.height = 300;
        next.set_hash = "55".repeat(32);
        assert!(matches!(
            client.advance(&next),
            Err(CheckpointVerifyError::SetChanged { .. })
        ));
        assert!(MobileLightClient::new(
            TrustedCheckpoint {
                block_hash: "XY".repeat(32),
                ..anchor()
            },
            7
        )
        .is_err());
    }
}
