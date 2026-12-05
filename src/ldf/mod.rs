//! LDF: dual finality over the two local lanes.
//!
//! Budlum never presents a state finalized by one consensus as final. A
//! checkpoint is final when both local lanes have certified it: lane A, the
//! stake lane (PoS validators), and lane B, the work lane
//! (`WORK_VALIDATOR`, [`crate::registry::RoleId`] 10). The certificate that
//! carries both lanes' signatures is the LDF certificate; the highest
//! checkpoint it covers is `final_height`.
//!
//! This module holds the LDF state the chain commits:
//!
//! * the LDF certificates of the window, keyed by checkpoint height;
//! * `final_height`, which never decreases;
//! * the latest deep lock;
//! * the echo attestations of the window (an external family's attestation
//!   that raises the grade);
//! * the current set roots of both lanes;
//! * the sidecar commitment of the latest checkpoint.
//!
//! Its root is the `ldf_v1` leaf of the Module Root Tree, and the global
//! header V12 carries `ldf_root`, `final_height`, `lane_set_roots`,
//! `deep_lock_digest`, `echo_root` and `sidecar_hash` from it
//! ([`LdfState::header_view`]).

use crate::core::hash::hash_fields_bytes;
use crate::core::module_tree::{empty_root, KeyedMerkle};
use crate::settlement::global_block::{
    LaneSetRoots, LdfHeaderView, ECHO_WINDOW_DOMAIN, LANE_SET_DOMAIN, LDF_WINDOW_DOMAIN,
    SIDECAR_DOMAIN,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How many LDF certificates and echo attestations the state keeps. Older
/// ones stay committed through the `prev_ldf_root` chain of the headers.
pub const LDF_WINDOW: usize = 64;

/// The LDF state the chain commits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdfState {
    /// LDF certificate digests of the window, by checkpoint height.
    pub certificates: BTreeMap<u64, [u8; 32]>,
    /// The highest checkpoint both lanes have certified.
    pub final_height: u64,
    /// Digest of the latest deep lock, if one has been taken.
    pub deep_lock: Option<[u8; 32]>,
    /// Echo attestation digests of the window, by `(checkpoint, echo domain)`.
    pub echoes: BTreeMap<(u64, u32), [u8; 32]>,
    /// Lane A members (stake lane) and their weights.
    pub lane_a: BTreeMap<[u8; 32], u128>,
    /// Lane B members (work lane) and their weights.
    pub lane_b: BTreeMap<[u8; 32], u128>,
    /// The sidecar commitment of the latest checkpoint.
    pub sidecar: Option<[u8; 32]>,
}

/// Why the LDF state refused a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdfError {
    /// A certificate would lower `final_height`.
    FinalHeightRegressed { current: u64, got: u64 },
    /// A different certificate is already recorded for this checkpoint.
    Conflicting { height: u64 },
}

fn lane_root(members: &BTreeMap<[u8; 32], u128>) -> [u8; 32] {
    let mut tree = KeyedMerkle::new(LANE_SET_DOMAIN);
    for (member, weight) in members {
        tree.insert(member.to_vec(), hash_fields_bytes(&[&weight.to_le_bytes()]));
    }
    tree.root()
}

impl LdfState {
    /// Record the LDF certificate of `height` and raise `final_height`.
    ///
    /// # Errors
    ///
    /// [`LdfError::Conflicting`] when another certificate is recorded for the
    /// height (two certificates for one checkpoint are equivocation evidence,
    /// not a replacement), and [`LdfError::FinalHeightRegressed`] when the
    /// height is below `final_height`.
    pub fn record_certificate(&mut self, height: u64, digest: [u8; 32]) -> Result<(), LdfError> {
        if let Some(existing) = self.certificates.get(&height) {
            if *existing != digest {
                return Err(LdfError::Conflicting { height });
            }
            return Ok(());
        }
        if height < self.final_height {
            return Err(LdfError::FinalHeightRegressed {
                current: self.final_height,
                got: height,
            });
        }
        self.certificates.insert(height, digest);
        self.final_height = height;
        while self.certificates.len() > LDF_WINDOW {
            self.certificates.pop_first();
        }
        Ok(())
    }

    /// Record an echo attestation for `checkpoint` from `domain`.
    pub fn record_echo(&mut self, checkpoint: u64, domain: u32, digest: [u8; 32]) {
        self.echoes.insert((checkpoint, domain), digest);
        while self.echoes.len() > LDF_WINDOW {
            self.echoes.pop_first();
        }
    }

    /// The LDF window root: every certificate of the window by height.
    #[must_use]
    pub fn ldf_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(LDF_WINDOW_DOMAIN);
        for (height, digest) in &self.certificates {
            tree.insert(height.to_be_bytes().to_vec(), *digest);
        }
        tree.root()
    }

    /// The echo window root.
    #[must_use]
    pub fn echo_root(&self) -> [u8; 32] {
        let mut tree = KeyedMerkle::new(ECHO_WINDOW_DOMAIN);
        for ((checkpoint, domain), digest) in &self.echoes {
            let mut key = checkpoint.to_be_bytes().to_vec();
            key.extend_from_slice(&domain.to_be_bytes());
            tree.insert(key, *digest);
        }
        tree.root()
    }

    /// The set roots of both lanes.
    #[must_use]
    pub fn lane_set_roots(&self) -> LaneSetRoots {
        LaneSetRoots {
            lane_a: lane_root(&self.lane_a),
            lane_b: lane_root(&self.lane_b),
        }
    }

    /// What the header carries from this state.
    #[must_use]
    pub fn header_view(&self) -> LdfHeaderView {
        LdfHeaderView {
            ldf_root: self.ldf_root(),
            final_height: self.final_height,
            lane_set_roots: self.lane_set_roots(),
            deep_lock_digest: self.deep_lock.unwrap_or([0u8; 32]),
            echo_root: self.echo_root(),
            sidecar_hash: self.sidecar.unwrap_or_else(|| empty_root(SIDECAR_DOMAIN)),
        }
    }

    /// The `ldf_v1` leaf of the Module Root Tree.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let view = self.header_view();
        hash_fields_bytes(&[
            b"BDLM_LDF_STATE_V1",
            &view.ldf_root,
            &view.final_height.to_le_bytes(),
            &view.lane_set_roots.lane_a,
            &view.lane_set_roots.lane_b,
            &view.deep_lock_digest,
            &view.echo_root,
            &view.sidecar_hash,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_height_only_rises_and_a_second_certificate_is_a_conflict() {
        let mut s = LdfState::default();
        s.record_certificate(10, [1; 32]).unwrap();
        s.record_certificate(20, [2; 32]).unwrap();
        assert_eq!(s.final_height, 20);
        assert_eq!(
            s.record_certificate(15, [3; 32]),
            Err(LdfError::FinalHeightRegressed {
                current: 20,
                got: 15
            })
        );
        assert_eq!(
            s.record_certificate(20, [9; 32]),
            Err(LdfError::Conflicting { height: 20 })
        );
        // The same certificate again is idempotent.
        s.record_certificate(20, [2; 32]).unwrap();
        assert_eq!(s.final_height, 20);
    }

    #[test]
    fn every_component_moves_the_root() {
        let base = LdfState::default();
        let r = base.root();
        let mut a = base.clone();
        a.record_certificate(10, [1; 32]).unwrap();
        assert_ne!(a.root(), r);
        let mut b = base.clone();
        b.record_echo(10, 3, [2; 32]);
        assert_ne!(b.root(), r);
        let mut c = base.clone();
        c.lane_b.insert([7; 32], 5);
        assert_ne!(c.root(), r);
        let mut d = base.clone();
        d.deep_lock = Some([4; 32]);
        assert_ne!(d.root(), r);
        let mut e = base;
        e.sidecar = Some([5; 32]);
        assert_ne!(e.root(), r);
    }

    #[test]
    fn the_window_is_bounded() {
        let mut s = LdfState::default();
        for h in 0..(LDF_WINDOW as u64 + 10) {
            s.record_certificate(h * 10, [u8::try_from(h % 251).unwrap(); 32])
                .unwrap();
        }
        assert_eq!(s.certificates.len(), LDF_WINDOW);
    }
}
